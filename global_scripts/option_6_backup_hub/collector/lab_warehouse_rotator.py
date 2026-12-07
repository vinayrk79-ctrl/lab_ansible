#!/usr/bin/env python3
import os
import sys
import shutil
import argparse
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "shared_utils"))
import lab_warehouse_paths as _wp

def rotate_warehouse(target_path):
    wh = str(_wp.warehouse_root())
    target_full_path = os.path.join(wh, target_path)
    history_base = os.path.join(wh, "history", target_path)

    v1 = os.path.join(history_base, "v1")
    v2 = os.path.join(history_base, "v2")
    v3 = os.path.join(history_base, "v3")

    if not os.path.exists(target_full_path):
        return

    os.makedirs(history_base, exist_ok=True)

    # v2 -> v3
    if os.path.exists(v2):
        if os.path.exists(v3):
            shutil.rmtree(v3)
        shutil.move(v2, v3)

    # v1 -> v2
    if os.path.exists(v1):
        shutil.move(v1, v2)

    # live -> v1
    # We copy the live directory instead of moving it so we keep the structure
    # Use os.link to create hardlinks instead of physical copies for speed
    # Reports are commonly rewritten in place. Hardlinks would let the next
    # report overwrite history; encrypted captures use atomic replacements.
    shutil.copytree(target_full_path, v1,
                    copy_function=shutil.copy2 if target_path == 'reports' else os.link)
    
    print(f"Successfully rotated {target_path} into history/v1, v2, v3")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Rotate LAB Data Warehouse")
    parser.add_argument("--target", required=True, help="Target directory (e.g., running_configs/encrypted)")
    args = parser.parse_args()
    rotate_warehouse(args.target)
