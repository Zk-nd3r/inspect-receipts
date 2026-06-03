"""Inspect AI entry-point target. Importing this module registers the hooks."""
from .hooks import ZAP1ReceiptHooks  # noqa: F401  (import side effect registers the hook)
