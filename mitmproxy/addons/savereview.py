"""
Review gates for exporting HTTP captures with the manual save commands.

When the ``save_review_required`` option is enabled, every HTTP flow has to be
explicitly approved through ``save.review.approve`` before it can be written
with ``save.file`` or ``save.har``. An approval is bound to the exact flow
object and its current version: if the flow is edited afterwards, the old
approval no longer matches and the flow has to be approved again.
"""

from __future__ import annotations

import contextlib
import copy
import os
import tempfile
import threading
from collections.abc import Sequence
from typing import Any

from mitmproxy import command
from mitmproxy import ctx
from mitmproxy import exceptions
from mitmproxy import flow
from mitmproxy import http
from mitmproxy.addonmanager import Loader
from mitmproxy.io import tnetstring


def review_state(f: flow.Flow) -> dict[str, Any]:
    """
    Return the state used to decide whether an approval still matches.

    The ``backup`` entry is excluded because it holds the pre-edit contents,
    which must not be part of the reviewed version and must never be handed
    out with an export.
    """
    state = f.get_state()
    state.pop("backup", None)
    return state


class StagedFile:
    """
    A file staged in the destination directory that is only moved into place
    through :meth:`commit`. A failed or aborted save never touches an
    existing destination file and never leaves a file behind where none
    existed before.
    """

    def __init__(self, path: str) -> None:
        self.destination = path
        directory = os.path.dirname(path) or "."
        try:
            fd, self._tmp_path = tempfile.mkstemp(
                prefix=".mitmproxy-save-", dir=directory
            )
        except OSError as e:
            raise exceptions.CommandError(e) from e
        self.fo = os.fdopen(fd, "wb")
        self._closed = False

    def __enter__(self) -> "StagedFile":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        # Only discard on errors; the happy path is closed by commit().
        if exc_type is not None and not self._closed:
            self.discard()

    def discard(self) -> None:
        if not self._closed:
            self.fo.close()
            self._closed = True
        with contextlib.suppress(OSError):
            os.unlink(self._tmp_path)

    def commit(self) -> None:
        """Atomically move the staged file to its destination."""
        self.fo.close()
        self._closed = True
        try:
            os.replace(self._tmp_path, self.destination)
        except OSError as e:
            with contextlib.suppress(OSError):
                os.unlink(self._tmp_path)
            raise exceptions.CommandError(e) from e


class SaveReview:
    def __init__(self) -> None:
        # Maps the exact in-process flow object to the state snapshot that was
        # reviewed. Object identity means copied or reloaded flows never
        # inherit an approval.
        self._approvals: dict[flow.Flow, dict[str, Any]] = {}
        self._lock = threading.RLock()

    def load(self, loader: Loader) -> None:
        loader.add_option(
            "save_review_required",
            bool,
            False,
            """
            Require explicit review approval for HTTP flows before they can be
            exported with the `save.file` or `save.har` commands. Approvals
            are managed through `save.review.approve` and
            `save.review.revoke` and do not survive option toggles, flow
            copies or flows reloaded from disk.
            """,
        )

    def configure(self, updated: set[str]) -> None:
        if "save_review_required" in updated and not ctx.options.save_review_required:
            # Toggling the option off and on again requires a fresh review.
            with self._lock:
                self._approvals.clear()

    def _require_enabled(self) -> None:
        if not ctx.options.save_review_required:
            raise exceptions.CommandError(
                "save_review_required is disabled, review commands are not available."
            )

    @command.command("save.review.approve")
    def approve(self, f: flow.Flow) -> None:
        """
        Approve the current version of a single HTTP flow for export. The
        approval only applies to this exact flow object in this process and
        becomes invalid as soon as the flow is edited.
        """
        self._require_enabled()
        if not isinstance(f, http.HTTPFlow):
            raise exceptions.CommandError("Only HTTP flows can be approved for review.")
        with self._lock:
            # Re-approving replaces any previous approval.
            self._approvals[f] = review_state(f)

    @command.command("save.review.revoke")
    def revoke(self, f: flow.Flow) -> None:
        """
        Revoke the approval of a single HTTP flow. Revoking a flow that was
        never approved (or whose approval is already stale) succeeds.
        """
        self._require_enabled()
        if not isinstance(f, http.HTTPFlow):
            raise exceptions.CommandError("Only HTTP flows can be revoked for review.")
        with self._lock:
            self._approvals.pop(f, None)

    def is_currently_approved(self, f: flow.Flow) -> bool:
        """Return whether this exact object has an approval for its current version."""
        with self._lock:
            approved = self._approvals.get(f)
            return approved is not None and approved == review_state(f)

    def admit(self, flows: Sequence[flow.Flow]) -> list[dict[str, Any]]:
        """
        Validate that every flow may be exported right now and return the
        reviewed state snapshots (without backups) that must be encoded.

        Raises CommandError if the flow list is empty, contains a non-HTTP
        flow or a flow without an approval for its current version.
        """
        if len(flows) == 0:
            raise exceptions.CommandError("At least one HTTP flow must be selected.")
        snapshots: list[dict[str, Any]] = []
        with self._lock:
            for f in flows:
                snapshot = self._approvals.get(f)
                if not isinstance(f, http.HTTPFlow) or snapshot is None:
                    raise exceptions.CommandError(
                        "All flows must be approved HTTP flows before they can be saved."
                    )
                if snapshot != review_state(f):
                    raise exceptions.CommandError(
                        "A flow has been modified after its review and needs to be "
                        "approved again."
                    )
                snapshots.append(copy.deepcopy(snapshot))
        return snapshots

    def stage(self, path: str) -> StagedFile:
        """Create a temporary destination file for an atomic reviewed save."""
        return StagedFile(path)

    def verify_and_commit(self, staged: StagedFile, flows: Sequence[flow.Flow]) -> None:
        """
        Re-validate all approvals and atomically move the staged export into
        place. Raises CommandError (and discards the staged file) if any
        approval has been revoked or gone stale while encoding was running.
        """
        with self._lock:
            # A concurrent revoke() blocks on this lock and therefore cannot
            # land between this check and the atomic replacement below.
            for f in flows:
                approved = self._approvals.get(f)
                if approved is None or approved != review_state(f):
                    staged.discard()
                    raise exceptions.CommandError(
                        "A flow's review approval was revoked or changed, the "
                        "save has been aborted."
                    )
            staged.commit()


def write_reviewed_dump(snapshots: Sequence[dict[str, Any]], fo: Any) -> None:
    """Write reviewed state snapshots as native mitmproxy flow records."""
    for snapshot in snapshots:
        tnetstring.dump(snapshot, fo)
