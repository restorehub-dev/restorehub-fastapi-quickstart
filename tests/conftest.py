import os

# app.main builds the app at import, so set config first.
os.environ.setdefault("SESSION_SECRET", "test-session-secret")
os.environ.setdefault("RESTOREHUB_CLIENT_ID", "rhc_test")
os.environ.setdefault("RESTOREHUB_CLIENT_SECRET", "rhs_test")
