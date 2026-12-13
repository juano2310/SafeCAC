"""Draw the SafeCAC app icon as a Windows .ico, from the drawing in
assets/brand/README.md: a full-bleed #0a0a09 tile with the mark at 80%.

Each size is drawn on its own, eight times over and scaled down, so the small
ones stay sharp. Needs Pillow.

    python3 scripts/windows/make-icon.py assets/brand/safecac.ico
"""

import sys

from PIL import Image, ImageDraw

SIZES = [16, 20, 24, 32, 40, 48, 64, 128, 256]
TILE = (0x0A, 0x0A, 0x09, 255)
LEFT = (0xFF, 0xA5, 0x85, 255)
CENTRE = (0xFF, 0x6A, 0x3D, 255)
RIGHT = (0xD4, 0x44, 0x1A, 255)
# The mark on its 24 grid: the plate, and the contacts and pad it is cut into.
PLATE = (2, 4, 22, 20)
RADIUS = 2.5
ROWS = [(4, 8.375), (9.625, 14.375), (15.625, 20)]
LEFT_X = (2, 7.875)
RIGHT_X = (16.125, 22)
PAD = (9.125, 4, 14.875, 20)
SCALE = 0.8
OVER = 8


def draw(size):
    big = size * OVER
    unit = big / 24

    def at(x, y):
        # The mark scaled about the tile's centre.
        return ((12 + (x - 12) * SCALE) * unit, (12 + (y - 12) * SCALE) * unit)

    def box(x0, y0, x1, y1):
        return [*at(x0, y0), *at(x1, y1)]

    tile = Image.new("RGBA", (big, big), TILE)
    mark = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    paint = ImageDraw.Draw(mark)
    for top, bottom in ROWS:
        paint.rectangle(box(LEFT_X[0], top, LEFT_X[1], bottom), fill=LEFT)
        paint.rectangle(box(RIGHT_X[0], top, RIGHT_X[1], bottom), fill=RIGHT)
    paint.rectangle(box(*PAD), fill=CENTRE)
    # The plate's rounded corners cut the contacts.
    clip = Image.new("L", (big, big), 0)
    ImageDraw.Draw(clip).rounded_rectangle(box(*PLATE), radius=RADIUS * SCALE * unit, fill=255)
    tile.alpha_composite(Image.composite(mark, Image.new("RGBA", (big, big)), clip))
    return tile.resize((size, size), Image.Resampling.BOX)


def main(out):
    images = [draw(size) for size in SIZES]
    images[-1].save(out, format="ICO", sizes=[(s, s) for s in SIZES], append_images=images[:-1])


if __name__ == "__main__":
    main(sys.argv[1])
