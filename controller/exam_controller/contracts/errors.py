"""Типы ошибок на границах приложения."""


class RequestError(ValueError):
    pass


class CertificateUnavailable(ValueError):
    pass


class FileTraceError(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.status = status
