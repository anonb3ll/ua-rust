def convert(amount):
    return amount * 2


def limit():
    return 10


class Rates:
    def count(self):
        return 1

    def ceiling(self):
        return limit() + self.count()
