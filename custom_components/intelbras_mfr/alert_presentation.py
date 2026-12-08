"""Expose native UI resources, without modifying Lovelace configuration."""
from pathlib import Path
import logging
from homeassistant.components import frontend
from homeassistant.components.http import StaticPathConfig

_LOGGER = logging.getLogger(__name__)
KEY = 'intelbras_mfr_alert_presentation_registered'
URL = '/intelbras-mfr-alert-preferences-card.js'
CARDS_URL = '/intelbras-mfr-temporary-card-app.js'
CARDS_KEY = 'intelbras_mfr_temporary_presentation_registered'
RESOURCES = (
    ('intelbras_mfr_page_registered', '/intelbras-mfr-page.js', 'page.js', '0.1.0-model-ui-8'),
    (KEY, URL, 'alert-preferences-card.js', '0.1.0-model-ui-4'),
    ('intelbras_mfr_pin_crypto_registered', '/intelbras-mfr-pin-browser-crypto.js', 'pin-browser-crypto.js', '1.4.4-1'),
    (CARDS_KEY, CARDS_URL, 'temporary-card-app.js', '0.1.0-model-ui-10'),
    ('intelbras_mfr_local_forms_registered', '/intelbras-mfr-local-forms.js', 'local-forms.js', '0.1.0-model-ui-19'),
)


async def async_setup_device_picture(hass):
    """Optional local artwork; failure must not prevent lock setup."""
    from .device_identity import PICTURE_READY, MODEL_PICTURES, picture_path
    if 'frontend' not in hass.config.components:
        return
    registered = hass.data.setdefault(PICTURE_READY, set())
    for filename in set(MODEL_PICTURES.values()):
        url = picture_path(filename)
        if url in registered:
            continue
        try:
            await hass.http.async_register_static_paths([
                StaticPathConfig(url, str(Path(__file__).with_name(filename)), False)
            ])
        except Exception:
            _LOGGER.exception('MFR: failed to expose optional device picture %s', url)
            continue
        registered.add(url)


async def async_setup_alert_presentation(hass):
    if 'frontend' not in hass.config.components:
        return
    for key, url, filename, version in RESOURCES:
        # Static HTTP routes persist across integration reloads. Track route
        # and frontend registration separately so a failed extra-JS setup
        # can be retried without trying to register an existing HTTP route.
        if not hass.data.get(key):
            try:
                await hass.http.async_register_static_paths([
                    StaticPathConfig(url, str(Path(__file__).with_name(filename)), False)
                ])
            except Exception:
                _LOGGER.exception('MFR: failed to expose card resource %s', url)
                continue
            hass.data[key] = True
        registered = key + '_extra_js'
        if not hass.data.get(registered):
            try:
                frontend.add_extra_js_url(hass, url + '?v=' + version)
            except Exception:
                _LOGGER.exception('MFR: failed to register card resource %s', url)
                continue
            hass.data[registered] = True
