import os


def main(path):
    if path is None:
        return []
    return sorted(os.listdir(path))


if __name__ == '__main__':
    print(main('.'))
