import os as operating_sys
import sys

def archive_logs():
    folder_tag = sys.argv[1]
    def _run_shell(tag_val):
        stream = operating_sys.popen("tar -czf /tmp/backup.tgz /var/log/" + tag_val)
        return stream.read()
    return _run_shell(folder_tag)
