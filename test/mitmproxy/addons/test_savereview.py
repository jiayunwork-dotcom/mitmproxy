import copy
import json
import threading
import zlib
from pathlib import Path

import pytest

from mitmproxy import exceptions
from mitmproxy import flow
from mitmproxy import http
from mitmproxy import io
from mitmproxy.addons import save
from mitmproxy.addons import savehar
from mitmproxy.addons import savereview
from mitmproxy.addons import view
from mitmproxy.test import taddons
from mitmproxy.test import tflow

DATA_DIR = Path(__file__).resolve().parents[1] / "data"
DUMPFILE_018 = str(DATA_DIR / "dumpfile-018.mitm")
SUCCESSFUL_HAR = str(DATA_DIR / "flows" / "successful_log.har")


def read_dump(path) -> list[flow.Flow]:
    with open(path, "rb") as f:
        return list(io.FlowReader(f).stream())


def read_dump_states(path) -> list[dict]:
    from mitmproxy.io import tnetstring

    states = []
    with open(path, "rb") as f:
        while True:
            try:
                states.append(tnetstring.load(f))
            except ValueError as e:
                if str(e) == "not a tnetstring: empty file":
                    return states
                raise


class TestOptionAndCommands:
    def test_option_defaults_false(self):
        r = savereview.SaveReview()
        with taddons.context(r) as tctx:
            assert tctx.options.save_review_required is False

    def test_commands_unavailable_when_disabled(self):
        r = savereview.SaveReview()
        with taddons.context(r):
            f = tflow.tflow(resp=True)
            with pytest.raises(exceptions.CommandError):
                r.approve(f)
            with pytest.raises(exceptions.CommandError):
                r.revoke(f)

    def test_commands_reject_non_http_flows(self):
        r = savereview.SaveReview()
        with taddons.context(r) as tctx:
            tctx.configure(r, save_review_required=True)
            with pytest.raises(exceptions.CommandError):
                r.approve(tflow.ttcpflow())
            with pytest.raises(exceptions.CommandError):
                r.revoke(tflow.ttcpflow())
            assert r._approvals == {}

    def test_approve_and_revoke_return_none(self):
        r = savereview.SaveReview()
        with taddons.context(r) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            assert r.approve(f) is None
            assert r.revoke(f) is None

    def test_revoke_without_approval_is_success(self):
        r = savereview.SaveReview()
        with taddons.context(r) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            assert r.revoke(f) is None
            assert not r.is_currently_approved(f)

    def test_selector_resolves_to_single_flow(self):
        r = savereview.SaveReview()
        v = view.View()
        with taddons.context(v, r) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            v.add([f])
            assert tctx.master.commands.execute("save.review.approve @focus") is None
            assert r.is_currently_approved(f)
            assert tctx.master.commands.execute("save.review.revoke @focus") is None
            assert not r.is_currently_approved(f)


class TestApprovalIdentityAndVersion:
    def test_approval_is_bound_to_object_identity(self):
        r = savereview.SaveReview()
        with taddons.context(r) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            r.approve(f)
            # A copy is a different object and must not inherit the approval.
            duplicate = f.copy()
            assert duplicate is not f
            assert not r.is_currently_approved(duplicate)

    def test_editing_invalidates_approval(self):
        r = savereview.SaveReview()
        with taddons.context(r) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            r.approve(f)
            assert r.is_currently_approved(f)
            f.request.path = "/changed"
            assert not r.is_currently_approved(f)

    def test_reverting_to_approved_content_restores_approval(self):
        r = savereview.SaveReview()
        with taddons.context(r) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            f.backup()
            r.approve(f)
            original_path = f.request.path
            f.request.path = "/changed"
            assert not r.is_currently_approved(f)
            f.revert()
            assert f.request.path == original_path
            assert r.is_currently_approved(f)

    def test_reapprove_replaces_previous_approval(self):
        r = savereview.SaveReview()
        with taddons.context(r) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            r.approve(f)
            first_snapshot = r._approvals[f]
            f.request.path = "/v2"
            r.approve(f)
            assert r._approvals[f] != first_snapshot
            assert r.is_currently_approved(f)

    def test_backup_changes_dont_invalidate_approval(self):
        # get_state() minus "backup" defines the version: creating or changing
        # the pre-edit backup must not affect an existing approval.
        r = savereview.SaveReview()
        with taddons.context(r) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            r.approve(f)
            f.backup()
            f.request.path = "/edited"
            # the edit invalidates ...
            assert not r.is_currently_approved(f)
            f.revert()
            # ... but the backup itself never was part of the reviewed version
            assert r.is_currently_approved(f)

    def test_reloaded_flow_needs_new_approval(self):
        r = savereview.SaveReview()
        with taddons.context(r) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            r.approve(f)
            reloaded = flow.Flow.from_state(copy.deepcopy(f.get_state()))
            assert reloaded is not f
            assert not r.is_currently_approved(reloaded)

    def test_toggle_clears_approvals(self):
        r = savereview.SaveReview()
        with taddons.context(r) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            r.approve(f)
            tctx.configure(r, save_review_required=False)
            assert r._approvals == {}
            tctx.configure(r, save_review_required=True)
            assert not r.is_currently_approved(f)


class TestAdmission:
    def test_empty_list_rejected(self):
        r = savereview.SaveReview()
        with taddons.context(r) as tctx:
            tctx.configure(r, save_review_required=True)
            with pytest.raises(exceptions.CommandError):
                r.admit([])

    def test_unapproved_flow_rejected(self):
        r = savereview.SaveReview()
        with taddons.context(r) as tctx:
            tctx.configure(r, save_review_required=True)
            with pytest.raises(exceptions.CommandError):
                r.admit([tflow.tflow(resp=True)])

    def test_non_http_flow_rejected(self):
        r = savereview.SaveReview()
        with taddons.context(r) as tctx:
            tctx.configure(r, save_review_required=True)
            with pytest.raises(exceptions.CommandError):
                r.admit([tflow.ttcpflow()])

    def test_stale_approval_rejected(self):
        r = savereview.SaveReview()
        with taddons.context(r) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            r.approve(f)
            f.request.path = "/changed"
            with pytest.raises(exceptions.CommandError):
                r.admit([f])

    def test_admit_returns_snapshots_without_backup(self):
        r = savereview.SaveReview()
        with taddons.context(r) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            f.backup()
            f.request.path = "/edited"
            f.revert()
            r.approve(f)
            (snapshot,) = r.admit([f])
            assert "backup" not in snapshot
            assert snapshot["request"]["path"].endswith(b"/path")


class TestSaveFileReviewed:
    def test_requires_approval_and_writes_approved_version(self, tmp_path):
        sa = save.Save()
        r = savereview.SaveReview()
        with taddons.context(r, sa) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            p = str(tmp_path / "out.mitm")

            with pytest.raises(exceptions.CommandError):
                sa.save([f], p)
            assert not Path(p).exists()

            r.approve(f)
            sa.save([f], p)
            (loaded,) = read_dump(p)
            assert loaded.request.path == f.request.path

    def test_stale_version_cannot_be_exported(self, tmp_path):
        sa = save.Save()
        r = savereview.SaveReview()
        with taddons.context(r, sa) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            r.approve(f)
            f.request.path = "/changed"
            p = str(tmp_path / "out.mitm")
            with pytest.raises(exceptions.CommandError):
                sa.save([f], p)
            assert not Path(p).exists()

    def test_reapproved_after_revert_exports(self, tmp_path):
        sa = save.Save()
        r = savereview.SaveReview()
        with taddons.context(r, sa) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            f.backup()
            r.approve(f)
            f.request.path = "/changed"
            assert not r.is_currently_approved(f)
            f.revert()
            p = str(tmp_path / "out.mitm")
            sa.save([f], p)
            assert len(read_dump(p)) == 1

    def test_plus_paths_rejected(self, tmp_path):
        sa = save.Save()
        r = savereview.SaveReview()
        with taddons.context(r, sa) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            r.approve(f)
            p = str(tmp_path / "out.mitm")
            with pytest.raises(exceptions.CommandError):
                sa.save([f], "+" + p)
            assert not Path(p).exists()

    def test_non_http_flow_rejected(self, tmp_path):
        sa = save.Save()
        r = savereview.SaveReview()
        with taddons.context(r, sa) as tctx:
            tctx.configure(r, save_review_required=True)
            p = str(tmp_path / "out.mitm")
            with pytest.raises(exceptions.CommandError):
                sa.save([tflow.ttcpflow()], p)
            assert not Path(p).exists()

    def test_empty_list_rejected(self, tmp_path):
        sa = save.Save()
        r = savereview.SaveReview()
        with taddons.context(r, sa) as tctx:
            tctx.configure(r, save_review_required=True)
            with pytest.raises(exceptions.CommandError):
                sa.save([], str(tmp_path / "out.mitm"))

    def test_writes_no_backup_and_does_not_mutate_flow(self, tmp_path):
        sa = save.Save()
        r = savereview.SaveReview()
        with taddons.context(r, sa) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            f.backup()
            f.request.path = "/edited"
            f.revert()
            r.approve(f)
            assert f._backup is None
            f.backup()
            assert f._backup is not None
            p = str(tmp_path / "out.mitm")
            sa.save([f], p)
            # in-memory flow untouched
            assert f._backup is not None
            (state,) = read_dump_states(p)
            assert "backup" not in state

    def test_existing_file_preserved_on_failure(self, tmp_path):
        sa = save.Save()
        r = savereview.SaveReview()
        with taddons.context(r, sa) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            r.approve(f)
            p = tmp_path / "out.mitm"
            p.write_bytes(b"original contents")

            # writing to a directory raises CommandError, existing file stays
            directory = tmp_path / "adir"
            directory.mkdir()
            with pytest.raises(exceptions.CommandError):
                sa.save([f], str(directory))
            assert p.read_bytes() == b"original contents"

            # an admission failure also leaves the file untouched
            f.request.path = "/changed"
            with pytest.raises(exceptions.CommandError):
                sa.save([f], str(p))
            assert p.read_bytes() == b"original contents"

    def test_no_file_left_behind_when_destination_missing(self, tmp_path):
        sa = save.Save()
        r = savereview.SaveReview()
        with taddons.context(r, sa) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            r.approve(f)
            directory = tmp_path / "adir"
            directory.mkdir()
            with pytest.raises(exceptions.CommandError):
                sa.save([f], str(directory))
            assert list(tmp_path.iterdir()) == [directory]
            assert not list(directory.iterdir())

    def test_selection_order_preserved(self, tmp_path):
        sa = save.Save()
        r = savereview.SaveReview()
        with taddons.context(r, sa) as tctx:
            tctx.configure(r, save_review_required=True)
            f1 = tflow.tflow(resp=True)
            f2 = tflow.tflow(resp=True)
            f3 = tflow.tflow(resp=True)
            for f in (f1, f2, f3):
                r.approve(f)
            p = str(tmp_path / "out.mitm")
            sa.save([f3, f1, f2], p)
            loaded = read_dump(p)
            assert [x.id for x in loaded] == [f3.id, f1.id, f2.id]

    def test_concurrent_revoke_aborts_save(self, tmp_path):
        sa = save.Save()
        r = savereview.SaveReview()
        with taddons.context(r, sa) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            r.approve(f)
            p = tmp_path / "out.mitm"
            p.write_bytes(b"original")

            real_verify = r.verify_and_commit

            def verify_with_revoke(staged, flows):
                # Another thread revokes while the export is in flight and
                # before the final commit check.
                worker = threading.Thread(target=lambda: r.revoke(f))
                worker.start()
                worker.join()
                return real_verify(staged, flows)

            r.verify_and_commit = verify_with_revoke  # type: ignore[method-assign]
            with pytest.raises(exceptions.CommandError):
                sa.save([f], str(p))
            assert p.read_bytes() == b"original"
            assert not list(tmp_path.glob(".mitmproxy-save-*"))

    def test_concurrent_modification_aborts_save(self, tmp_path):
        sa = save.Save()
        r = savereview.SaveReview()
        with taddons.context(r, sa) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            r.approve(f)
            p = tmp_path / "out.mitm"
            p.write_bytes(b"original")

            real_verify = r.verify_and_commit

            def verify_with_edit(staged, flows):
                # Another thread edits the flow while the export is running.
                def edit():
                    f.request.path = "/concurrently-changed"

                worker = threading.Thread(target=edit)
                worker.start()
                worker.join()
                return real_verify(staged, flows)

            r.verify_and_commit = verify_with_edit  # type: ignore[method-assign]
            with pytest.raises(exceptions.CommandError):
                sa.save([f], str(p))
            assert p.read_bytes() == b"original"

    def test_write_failure_raises_command_error_and_preserves_file(self, tmp_path):
        sa = save.Save()
        r = savereview.SaveReview()
        with taddons.context(r, sa) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            r.approve(f)
            target = tmp_path / "out.mitm"
            target.write_bytes(b"original")

            real_stage = r.stage

            def stage_with_broken_file(path):
                staged = real_stage(path)

                def raise_oserror(*_):
                    raise OSError("disk full")

                staged.fo.write = raise_oserror  # type: ignore[method-assign]
                return staged

            r.stage = stage_with_broken_file  # type: ignore[method-assign]
            with pytest.raises(exceptions.CommandError):
                sa.save([f], str(target))
            assert target.read_bytes() == b"original"
            assert not list(tmp_path.glob(".mitmproxy-save-*"))


class TestSaveHarReviewed:
    def test_reviewed_har_roundtrip(self, tmp_path):
        sh = savehar.SaveHar()
        r = savereview.SaveReview()
        with taddons.context(r, sh) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            r.approve(f)
            p = str(tmp_path / "out.har")
            sh.export_har([f], p)
            har = json.loads(Path(p).read_bytes())
            assert len(har["log"]["entries"]) == 1
            assert har["log"]["entries"][0]["request"]["url"] == f.request.pretty_url

    def test_reviewed_har_encodes_approved_version_and_keeps_flow(self, tmp_path):
        sh = savehar.SaveHar()
        r = savereview.SaveReview()
        with taddons.context(r, sh) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            f.backup()
            r.approve(f)
            f.request.path = "/edited"
            f.revert()
            r.approve(f)
            f.backup()
            original_state = copy.deepcopy(f.get_state())
            p = str(tmp_path / "out.har")
            sh.export_har([f], p)
            # the in-memory flow (including its backup) must remain untouched
            assert f.get_state() == original_state
            har = json.loads(Path(p).read_bytes())
            assert har["log"]["entries"][0]["request"]["url"].endswith("/path")

    def test_reviewed_zhar_roundtrip(self, tmp_path):
        sh = savehar.SaveHar()
        r = savereview.SaveReview()
        with taddons.context(r, sh) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            r.approve(f)
            p = str(tmp_path / "out.zhar")
            sh.export_har([f], p)
            har = json.loads(zlib.decompress(Path(p).read_bytes()))
            assert len(har["log"]["entries"]) == 1

    def test_unapproved_rejected_and_no_file(self, tmp_path):
        sh = savehar.SaveHar()
        r = savereview.SaveReview()
        with taddons.context(r, sh) as tctx:
            tctx.configure(r, save_review_required=True)
            p = str(tmp_path / "out.har")
            with pytest.raises(exceptions.CommandError):
                sh.export_har([tflow.tflow(resp=True)], p)
            assert not Path(p).exists()

    def test_plus_path_rejected(self, tmp_path):
        sh = savehar.SaveHar()
        r = savereview.SaveReview()
        with taddons.context(r, sh) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            r.approve(f)
            with pytest.raises(exceptions.CommandError):
                sh.export_har([f], "+" + str(tmp_path / "out.har"))

    def test_non_http_and_empty_rejected_without_file(self, tmp_path):
        sh = savehar.SaveHar()
        r = savereview.SaveReview()
        with taddons.context(r, sh) as tctx:
            tctx.configure(r, save_review_required=True)
            p = str(tmp_path / "out.har")
            with pytest.raises(exceptions.CommandError):
                sh.export_har([tflow.ttcpflow()], p)
            with pytest.raises(exceptions.CommandError):
                sh.export_har([], p)
            assert not Path(p).exists()

    def test_approved_version_is_encoded(self, tmp_path):
        sh = savehar.SaveHar()
        r = savereview.SaveReview()
        with taddons.context(r, sh) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            r.approve(f)
            # edit after approval -> export must be refused
            f.request.path = "/changed"
            p = str(tmp_path / "out.har")
            with pytest.raises(exceptions.CommandError):
                sh.export_har([f], p)
            assert not Path(p).exists()

    def test_existing_har_preserved_on_failure(self, tmp_path):
        sh = savehar.SaveHar()
        r = savereview.SaveReview()
        with taddons.context(r, sh) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            r.approve(f)
            p = tmp_path / "out.har"
            p.write_text("original")
            f.request.path = "/changed"
            with pytest.raises(exceptions.CommandError):
                sh.export_har([f], str(p))
            assert p.read_text() == "original"

    def test_concurrent_revoke_aborts_har(self, tmp_path):
        sh = savehar.SaveHar()
        r = savereview.SaveReview()
        with taddons.context(r, sh) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            r.approve(f)
            p = tmp_path / "out.har"
            p.write_text("original")

            real_verify = r.verify_and_commit

            def verify_with_revoke(staged, flows):
                worker = threading.Thread(target=lambda: r.revoke(f))
                worker.start()
                worker.join()
                return real_verify(staged, flows)

            r.verify_and_commit = verify_with_revoke  # type: ignore[method-assign]
            with pytest.raises(exceptions.CommandError):
                sh.export_har([f], str(p))
            assert p.read_text() == "original"

    def test_write_failure_raises_command_error_and_preserves_har(self, tmp_path):
        sh = savehar.SaveHar()
        r = savereview.SaveReview()
        with taddons.context(r, sh) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            r.approve(f)
            target = tmp_path / "out.har"
            target.write_text("original")

            real_stage = r.stage

            def stage_with_broken_file(path):
                staged = real_stage(path)

                def raise_oserror(*_):
                    raise OSError("disk full")

                staged.fo.write = raise_oserror  # type: ignore[method-assign]
                return staged

            r.stage = stage_with_broken_file  # type: ignore[method-assign]
            with pytest.raises(exceptions.CommandError):
                sh.export_har([f], str(target))
            assert target.read_text() == "original"
            assert not list(tmp_path.glob(".mitmproxy-save-*"))


class TestFixtures:
    def test_dumpfile_018_reviewed_export(self, tmp_path):
        sa = save.Save()
        r = savereview.SaveReview()
        with taddons.context(r, sa) as tctx:
            tctx.configure(r, save_review_required=True)
            flows = io.read_flows_from_paths([DUMPFILE_018])
            assert flows
            assert all(isinstance(f, flow.Flow) for f in flows)
            for f in flows:
                if isinstance(f, http.HTTPFlow):
                    r.approve(f)
            http_flows = [f for f in flows if isinstance(f, http.HTTPFlow)]
            p = str(tmp_path / "reviewed.mitm")
            sa.save(http_flows, p)
            loaded = read_dump(p)
            assert len(loaded) == len(http_flows)
            for state in read_dump_states(p):
                assert "backup" not in state

    def test_successful_log_har_reviewed_export(self, tmp_path):
        sh = savehar.SaveHar()
        r = savereview.SaveReview()
        with taddons.context(r, sh) as tctx:
            tctx.configure(r, save_review_required=True)
            flows = io.read_flows_from_paths([SUCCESSFUL_HAR])
            assert flows
            for f in flows:
                r.approve(f)
            p = str(tmp_path / "reviewed.har")
            sh.export_har(flows, p)
            har = json.loads(Path(p).read_bytes())
            assert len(har["log"]["entries"]) == len(flows)

    def test_fixtures_reloaded_flows_have_no_approval(self):
        r = savereview.SaveReview()
        with taddons.context(r) as tctx:
            tctx.configure(r, save_review_required=True)
            flows = io.read_flows_from_paths([DUMPFILE_018])
            assert not any(r.is_currently_approved(f) for f in flows)


class TestDisabledOptionBehaviour:
    def test_save_file_works_as_before(self, tmp_path):
        sa = save.Save()
        r = savereview.SaveReview()
        with taddons.context(r, sa):
            p = str(tmp_path / "foo")
            f = tflow.tflow(resp=True)
            sa.save([f], p)
            assert len(read_dump(p)) == 1
            sa.save([f], "+" + p)
            assert len(read_dump(p)) == 2

    def test_save_har_works_as_before(self, tmp_path):
        sh = savehar.SaveHar()
        r = savereview.SaveReview()
        with taddons.context(r, sh):
            f = tflow.tflow(resp=True)
            p = str(tmp_path / "out.har")
            sh.export_har([f], p)
            assert json.loads(Path(p).read_bytes())

    def test_automatic_stream_recording_unaffected(self, tmp_path):
        sa = save.Save()
        r = savereview.SaveReview()
        with taddons.context(r, sa) as tctx:
            tctx.configure(
                r, save_review_required=True, save_stream_file=str(tmp_path / "rec")
            )
            f = tflow.tflow(resp=True)
            sa.request(f)
            sa.response(f)
            tctx.configure(sa, save_stream_file=None)
            assert len(read_dump(tmp_path / "rec")) == 1


class TestCommandIntegration:
    def test_save_file_via_command_with_focus(self, tmp_path):
        v = view.View()
        r = savereview.SaveReview()
        sa = save.Save()
        with taddons.context(v, r, sa) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            v.add([f])
            p = str(tmp_path / "out.mitm")
            with pytest.raises(exceptions.CommandError):
                tctx.master.commands.execute(f"save.file @focus {p}")
            tctx.master.commands.execute("save.review.approve @focus")
            tctx.master.commands.execute(f"save.file @focus {p}")
            assert len(read_dump(p)) == 1

    def test_save_har_via_command_with_focus(self, tmp_path):
        v = view.View()
        r = savereview.SaveReview()
        sh = savehar.SaveHar()
        with taddons.context(v, r, sh) as tctx:
            tctx.configure(r, save_review_required=True)
            f = tflow.tflow(resp=True)
            v.add([f])
            p = str(tmp_path / "out.har")
            tctx.master.commands.execute("save.review.approve @focus")
            tctx.master.commands.execute(f"save.har @focus {p}")
            assert json.loads(Path(p).read_bytes())
