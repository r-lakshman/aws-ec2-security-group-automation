import os
import runpy
import sys
from pathlib import Path


sys.stdout = open(os.devnull, "w", encoding="utf-8")
sys.stderr = open(os.devnull, "w", encoding="utf-8")
repo_root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo_root))
os.chdir(repo_root)

runpy.run_module("src.update_security_group", run_name="__main__")
