"""PyInstaller 的入口脚本。

不要直接拿 poolgate/__main__.py 当入口：那里的相对导入（from .config import …）
在没有包上下文时会失败。这里做一层转发。
"""
from poolgate.__main__ import main

if __name__ == "__main__":
    main()