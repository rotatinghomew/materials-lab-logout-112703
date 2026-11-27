# 公共测量终端的单点退出

三个应用与跨设备的联邦会话记录的本地资料以 JSON 保存，全部身份、系统与输入均为合成。资料服务只回放各参与方提供的事实。

需要 Python 3.11 和 OpenSSL 3。运行 `python3 -m unittest discover -s tests -v` 核对项目资料和本地接入。运行 `python3 replay.py` 启动回放服务，默认监听 `127.0.0.1:8765`。访问 `/streams` 查看资料名称，`/streams/名称` 读取相应资料，`/timeline?through=60` 读取截至演练时刻 60 收到的事件。也可直接读取 `data/` 中的原始文件。

签名来源的核对使用 OpenSSL 3。

## 资料约定

当前演练使用身份提供方标准化后的本地消息，事件体已经从受控的隔离演练端导出。应用标识与提供方标识来自 applications 和 providers，不从邮箱中推断。登录的 idp_session 只在同一 provider 下唯一，app_session 只在相应应用下唯一。login_samples 是初始登录事实。公共终端上的下一次登录与上一次具有独立标识。
timeline 中 return 指应用连接恢复。receipt 里的 request 是该次退出操作号，app_sessions 是应用已核清的会话，不含未确认会话。proofs 中各业务端 public key 是演练信任材料。登录、关闭请求和回执类型的演练消息由相应发送端独立签发，文件格式为原始 JSON 字节和 Ed25519 二进制签名。
