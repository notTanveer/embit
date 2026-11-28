class raises:
    def __init__(self, exc, match=None):
        self.exc = exc
        self.match = match

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, tb):
        if exc_type is None:
            raise AssertionError("%r not raised" % self.exc)
        if not issubclass(exc_type, self.exc):
            return False
        if self.match is not None and self.match not in str(exc_value):
            raise AssertionError("%r not in %r" % (self.match, str(exc_value)))
        return True


def parametrize(names, values, ids=None):
    names = [n.strip() for n in names.split(",")]

    def deco(fn):
        def wrapper(self, **kw):
            for value in values:
                case = dict(kw)
                case.update(zip(names, value if len(names) > 1 else (value,)))
                try:
                    fn(self, **case)
                except Exception:
                    print("failed case:", case)
                    raise

        return wrapper

    return deco
