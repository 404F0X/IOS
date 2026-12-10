"""Fixed bounded cooperative wait; parent deadline must win before CPU limit."""
import time
for _ in range(100):
    time.sleep(0.1)
raise SystemExit(89)
