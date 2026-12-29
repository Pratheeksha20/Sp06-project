import sys

from .cli import run_demo


def main() -> int:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "demo"
    if cmd == "demo":
        return 0 if run_demo() else 1
    if cmd == "serve":
        import uvicorn
        uvicorn.run("sp06.api:app", host="127.0.0.1", port=8006)
        return 0
    if cmd == "adduser" and len(sys.argv) == 4:
        from .auth import add_user_interactive
        return add_user_interactive(sys.argv[2], sys.argv[3])
    print("usage: python -m sp06 [demo | serve | adduser NAME requester|approver|admin]")
    return 2


raise SystemExit(main())
