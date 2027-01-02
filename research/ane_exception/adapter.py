"""Use the accepted R77 engine for target initialization and exception-vector instructions."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane'))
from handler_adapter import run
