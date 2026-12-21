import os
import runpy
import timeout_decorator

# Windows không có signal.SIGALRM, nên tắt giới hạn thời gian 5 giây của test.
timeout_decorator.timeout = lambda *args, **kwargs: (lambda f: f)

here = os.path.dirname(os.path.abspath(__file__))
runpy.run_path(os.path.join(here, "test_messenger.py"), run_name="__main__")