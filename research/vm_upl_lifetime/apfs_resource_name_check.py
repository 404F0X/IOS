"""Run only the two new independent APFS resource-name snprintf ABIs."""
import argparse
from pathlib import Path
from apfs_resource_name import KERNEL, SOURCE_MAP, OUTPUT, run

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, default=KERNEL)
    parser.add_argument("--source-map", type=Path, default=SOURCE_MAP)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    run(args.kernel, args.source_map, args.output)
