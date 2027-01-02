"""Reuse the accepted R77 Frame/Bus ABI for the continuous SET2 queue path."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ane'))
from handler_adapter import run
