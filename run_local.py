"""Local test launcher: fixed test secrets so the webhook and manual unlock can be exercised. Not for production."""
import os, pathlib, sys

os.environ.setdefault("STRIPE_WEBHOOK_SECRET", "whsec_local_test_only")
os.environ.setdefault("ADMIN_TOKEN", "local-test-token")
os.environ.setdefault("CONTACT_EMAIL", "")
sys.path.insert(0, str(pathlib.Path(__file__).parent))
os.chdir(pathlib.Path(__file__).parent)
import app  # noqa: E402

app.start_worker()
app.app.run(host="127.0.0.1", port=5057, debug=False)
