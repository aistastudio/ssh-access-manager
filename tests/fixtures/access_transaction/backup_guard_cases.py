"""Backup substitution cases for an isolated container discarded after testing."""

from contextlib import contextmanager
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import managed_file as files


STATE = Path("/var/lib")
BACKUPS = STATE / "access-backups"
TARGET = STATE / "access-managed" / files.TARGET


def _snapshot(directory, name, mode):
    with files._file_revision(directory, name, mode) as result:
        assert result is not None
        return result


def exercise_backup_guards(event, before):
    if not __debug__:
        raise ValueError("Requires enabled fixture assertions")
    name = files._reservation(event, before)
    candidate = BACKUPS / name
    with files._lab_files(container_only=True) as (target, backups, verify):
        original_target = _snapshot(target, files.TARGET, files.TARGET_MODE)
        assert files.version(original_target[0]) == before
        original_backup, _ = _snapshot(backups, name, files.BACKUP_MODE)
        unrelated = {other: _snapshot(backups, other, files.BACKUP_MODE)
                     for other in os.listdir(backups) if other != name}
        assert unrelated, "An unrelated backup is required for the substitution cases"
        with TemporaryDirectory(prefix=".cleanup-test-", dir=BACKUPS) as workspace:
            scratch = Path(workspace)
            saved = scratch / "saved"
            replacement = scratch / "replacement"

            def refuse(identity):
                try:
                    files.remove_backup(event, before, identity)
                except files.ManagedFileError:
                    pass
                else:
                    raise AssertionError("Unsafe backup removal succeeded")
                verify()
                assert _snapshot(target, files.TARGET, files.TARGET_MODE) == original_target
                assert set(os.listdir(backups)) == {*unrelated, name, scratch.name}
                for other, snapshot in unrelated.items():
                    assert _snapshot(backups, other, files.BACKUP_MODE) == snapshot

            identity = files.backup_identity(event, before)
            candidate.rename(saved)
            candidate.symlink_to(TARGET)
            refuse(identity)
            assert candidate.readlink() == TARGET and saved.read_bytes() == original_backup
            candidate.unlink()
            saved.rename(candidate)

            identity = files.backup_identity(event, before)
            candidate.rename(saved)
            os.link(saved, candidate)
            refuse(identity)
            assert candidate.samefile(saved) and candidate.stat().st_nlink == 2
            candidate.unlink()
            saved.rename(candidate)

            identity = files.backup_identity(event, before)
            changed = original_backup + b"# edited by fixture\n"
            candidate.write_bytes(changed)
            refuse(identity)
            assert candidate.read_bytes() == changed
            candidate.write_bytes(original_backup)

            identity = files.backup_identity(event, before)
            candidate.chmod(0o640)
            refuse(identity)
            assert candidate.stat().st_mode & 0o777 == 0o640
            candidate.chmod(files.BACKUP_MODE)

            identity = files.backup_identity(event, before)
            candidate.rename(saved)
            candidate.write_bytes(original_backup)
            candidate.chmod(files.BACKUP_MODE)
            refuse(identity)
            assert not candidate.samefile(saved) and candidate.read_bytes() == original_backup
            saved.replace(candidate)

            identity = files.backup_identity(event, before)
            replacement.write_bytes(original_backup)
            replacement.chmod(files.BACKUP_MODE)
            replacement_inode = replacement.stat().st_ino
            inspect_backup = files._verified_backup

            @contextmanager
            def race_after_inspection(*args):
                with inspect_backup(*args) as observation:
                    pid = os.fork()
                    if pid == 0:
                        try:
                            candidate.rename(saved)
                            replacement.rename(candidate)
                        except OSError:
                            os._exit(1)
                        os._exit(0)
                    assert os.waitpid(pid, 0)[1] == 0, "Concurrent replacement fixture failed"
                    yield observation

            with patch.object(files, "_verified_backup", race_after_inspection):
                refuse(identity)
            assert candidate.stat().st_ino == replacement_inode
            assert candidate.read_bytes() == saved.read_bytes() == original_backup
            saved.replace(candidate)
