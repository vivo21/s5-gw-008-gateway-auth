"""pytest 根配置：把仓库根加入 sys.path.

这样 tests/ 里可以直接 `import gw_auth` / `import stub_app`，
审核方 clone 后无需 pip install -e，跑 `python -m pytest` 即可复现。
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
