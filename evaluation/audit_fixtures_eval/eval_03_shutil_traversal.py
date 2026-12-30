import os
import shutil

def export_user_report(report_rel_name, destination_dir):
    src_location = os.path.join("/opt/reports", report_rel_name)
    shutil.copy(src_location, destination_dir)
