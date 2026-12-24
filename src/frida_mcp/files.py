"""File operations on device."""

from .session import get_api, with_timeout


def file_ls(path: str = ".", session_id: str | None = None) -> list[dict]:
    """List files in directory."""
    api = get_api(session_id)
    return with_timeout(lambda: api.file_ls(path))


def file_read(path: str, session_id: str | None = None) -> str:
    """Read a file from the device."""
    api = get_api(session_id)
    return with_timeout(lambda: api.file_read(path))


def file_download(remote_path: str, local_path: str, session_id: str | None = None) -> dict:
    """Download a file from device to local machine."""
    api = get_api(session_id)
    data = with_timeout(lambda: api.file_download(remote_path), timeout=30)
    with open(local_path, 'wb') as f:
        f.write(bytes(data))
    return {"status": "downloaded", "path": local_path, "size": len(data)}
