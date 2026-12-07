"""Presentation-only text for shared notifications, using the HA system language."""

_EN = {'Abertura remota': 'Remote unlock', 'Porta aberta por dentro': 'Door opened from inside', 'Fechadura aberta por dentro': 'Door opened from inside', 'Digital': 'Fingerprint', 'Tag RFID': 'RFID tag', 'Senha pessoal': 'Personal PIN', 'Senha de administrador': 'Administrator PIN', 'Senha temporária': 'Temporary password', 'Método não identificado': 'Unknown access method', 'Acesso de emergência': 'Emergency access', 'Acesso registrado': 'Access recorded', 'Pessoa': 'Person', 'Credencial': 'Credential', 'Horário': 'Time', 'Falhas consecutivas de acesso': 'Repeated access failures', 'Falhas consecutivas de acesso por {method}.': 'Repeated access failures by {method}.', 'digital': 'fingerprint', 'Alerta de possível arrombamento.': 'Possible tampering alert.', 'Possível arrombamento': 'Possible tampering', 'Verifique a segurança do local sem se expor a riscos.': 'Check the security of the premises without putting yourself at risk.', 'Lingueta bloqueada': 'Jammed bolt', 'Verifique o mecanismo da fechadura presencialmente.': 'Check the lock mechanism in person.', 'Bateria baixa': 'Low battery', 'Bateria': 'Battery'}


_EN.update({"Tentativa de acesso incorreta": "Incorrect access attempt",
            "Tentativa de acesso incorreta por {method}.": "Incorrect access attempt by {method}.",
            "Senha pessoal": "Personal PIN", "Tag RFID": "RFID tag", "Senha dinâmica": "Dynamic PIN"})


def text(hass, message):
    language = getattr(getattr(hass, "config", None), "language", None)
    if not isinstance(language, str) or not language.strip() or language.lower().replace("_", "-").split("-", 1)[0] == "pt":
        return message
    return _EN.get(message, message)
