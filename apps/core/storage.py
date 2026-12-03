"""Custom storage that keeps user-supplied evidence out of the public web root.

`base_url` is intentionally ``None``: Django will never render a public URL for
a private upload, so every download has to pass an authorisation check in a
view (`apps.scanner.views.serve_private_upload`).
"""

from django.conf import settings
from django.core.files.storage import FileSystemStorage


class PrivateMediaStorage(FileSystemStorage):
    def __init__(self, **kwargs):
        kwargs.setdefault("location", settings.MEDIA_ROOT / settings.AEGIS_PRIVATE_UPLOAD_DIR)
        kwargs.setdefault("base_url", None)
        super().__init__(**kwargs)


private_media_storage = PrivateMediaStorage()
