"""启动公共终端联邦退出演练服务。

    python3 -m logout_coord --port 8766

页面 ``/`` 给出值班台视图；``/api/*`` 提供查询与操作入口。默认按 `data/`
中的完整时间线载入，可用 ``--through`` 停在某一演练时刻。
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .drill import load_drill
from .web import make_server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="公共终端联邦退出演练服务")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--through", type=int, default=10**9, help="载入到此演练时刻为止的事件")
    parser.add_argument("--allow-unsigned-drill", action="store_true",
                        help="允许在本地扮演终端发起退出（默认要求终端签名）")
    args = parser.parse_args(argv)
    # 先完整载入一次，资料或签名有问题时直接失败而不是等到第一个请求。
    load_drill(args.root, through=args.through, strict=True)
    server = make_server(args.host, args.port, args.root, args.through,
                         strict=not args.allow_unsigned_drill)
    print(json.dumps({"listening": f"http://{args.host}:{server.server_port}/",
                      "through": args.through}, ensure_ascii=False), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
