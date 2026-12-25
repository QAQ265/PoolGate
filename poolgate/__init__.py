"""统一聚合网关骨架：把多个反代的账号额度合并成一个池子，对外只暴露一套 key。"""

import sys

# 不写 .pyc 字节码缓存。某些杀软会把含 RSA 公钥 / 自定义 base64 字母表的模块的
# 编译缓存误判为 Backdoor/Meterpreter 并隔离，源码本身干净。这里关掉写缓存，
# 免得每次启动都被重新生成并反复告警。
sys.dont_write_bytecode = True
