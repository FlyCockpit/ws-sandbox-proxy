# Shared by the command and connect launchers after dropping to the guest uid.
import os


def set_guest_environment(account, uid):
    os.environ.update(USER=account.pw_name, LOGNAME=account.pw_name,
                      HOME=account.pw_dir, SHELL=account.pw_shell)
    runtime_dir = "/run/user/%d" % uid
    if os.path.isdir(runtime_dir):
        os.environ["XDG_RUNTIME_DIR"] = runtime_dir
    else:
        os.environ.pop("XDG_RUNTIME_DIR", None)
