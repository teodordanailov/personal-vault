"""Exercise the release workflow's tag resolution against a remote Git repository."""

import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "resolve-release-version.sh"


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


@pytest.fixture
def release_checkout(tmp_path: Path) -> Path:
    remote = tmp_path / "remote"
    remote.mkdir()
    _git(remote, "init", "--object-format=sha256")
    _git(remote, "config", "user.name", "Release Test")
    _git(remote, "config", "user.email", "release@example.invalid")
    _git(remote, "config", "commit.gpgsign", "false")
    _git(remote, "config", "tag.gpgSign", "false")
    _git(remote, "commit", "--allow-empty", "-m", "Previous release")
    _git(remote, "tag", "v1.2.2")
    _git(remote, "commit", "--allow-empty", "-m", "Current release")
    _git(remote, "tag", "-a", "v1.2.3-rc.1", "-m", "Release candidate")
    _git(remote, "tag", "v1.2.3")
    _git(remote, "tag", "tree-tag", _git(remote, "rev-parse", "HEAD^{tree}"))

    checkout = tmp_path / "checkout"
    checkout.mkdir()
    _git(checkout, "init", "--object-format=sha256")
    _git(checkout, "remote", "add", "origin", str(remote))
    _git(
        checkout,
        "fetch",
        "--no-tags",
        "--depth=1",
        "origin",
        _git(remote, "rev-parse", "HEAD"),
    )
    _git(checkout, "checkout", "--detach", "FETCH_HEAD")
    return checkout


@pytest.mark.parametrize("tag", ["v1.2.3-rc.1", "v1.2.3"])
def test_release_version_resolves_the_selected_tag(
    release_checkout: Path, tag: str
) -> None:
    result = subprocess.run(
        ["bash", str(SCRIPT), tag],
        cwd=release_checkout,
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout.strip() == tag


@pytest.mark.parametrize(
    ("tag", "message"),
    [
        ("", "Supply a valid Git release tag"),
        ("v1.2.3:HEAD", "Supply a valid Git release tag"),
        ("v9.9.9", "Cannot fetch release tag v9.9.9 from origin"),
        ("v1.2.2", "The checked-out commit is"),
        ("tree-tag", "must point to a commit"),
    ],
)
def test_release_version_rejects_unresolved_tags(
    release_checkout: Path, tag: str, message: str
) -> None:
    result = subprocess.run(
        ["bash", str(SCRIPT), tag],
        cwd=release_checkout,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
    assert result.stdout == ""
    assert message in result.stderr
