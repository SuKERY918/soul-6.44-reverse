import sys, zipfile, os


def main(apk, out):
    z = zipfile.ZipFile(apk)
    n = 0
    for i in z.infolist():
        if i.filename.startswith(('lib/', 'assets/')):
            z.extract(i, out)
            n += 1
    print(f'extracted {n} entries -> {out}')


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
