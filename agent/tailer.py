"""Follow a growing log file, like `tail -f`, and remember where it stopped.

Handles: half-written last lines, the file being rotated or emptied, and restarts (the position is
saved in a small state file so nothing is read twice or skipped)."""
import json
import os


class Tailer:
    def __init__(self, path, state_path=None, from_start=False):
        self.path = path
        self.state_path = state_path or path + ".agent-state.json"
        self.offset, self.inode = 0, None
        state = self._load()
        if state:
            self.offset, self.inode = state.get("offset", 0), state.get("inode")
        elif not from_start and os.path.exists(path):
            self.offset = os.path.getsize(path)      # first run: only look at NEW lines

    def _load(self):
        try:
            with open(self.state_path) as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    def commit(self):
        """Save the position. Called only after the lines read so far were delivered."""
        tmp = self.state_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"offset": self.offset, "inode": self.inode}, f)
        os.replace(tmp, self.state_path)

    def read_new_lines(self):
        try:
            st = os.stat(self.path)
        except OSError:
            return []                                  # file not there yet; keep waiting
        inode = st.st_ino or None
        if (self.inode and inode and inode != self.inode) or st.st_size < self.offset:
            self.offset = 0                            # rotated or truncated: start from the top
        self.inode = inode
        if st.st_size == self.offset:
            return []
        with open(self.path, "rb") as f:
            f.seek(self.offset)
            data = f.read()
        end = data.rfind(b"\n")
        if end == -1:
            return []                                  # only a half-written line so far
        self.offset += end + 1
        return data[: end + 1].decode("utf-8", "replace").splitlines()
