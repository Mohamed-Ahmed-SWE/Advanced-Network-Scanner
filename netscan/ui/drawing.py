"""Icons and charts, drawn in code so they stay sharp on every screen."""
from PIL import Image, ImageChops, ImageColor, ImageDraw

SMOOTH = 4  # Draw bigger, then shrink, for clean edges


class Pen:
    """Draws on a 24 x 24 grid"""

    def __init__(self, size, color):
        self.k = size * SMOOTH / 24
        self.color = color
        self.image = Image.new("RGBA", (size * SMOOTH, size * SMOOTH))
        self.draw = ImageDraw.Draw(self.image)

    def width(self, w):
        return max(1, round(w * self.k))

    def line(self, *points, w=1.8):
        scaled = [(x * self.k, y * self.k) for x, y in points]
        self.draw.line(scaled, fill=self.color, width=self.width(w), joint="curve")
        for x, y in points:
            self.dot(x, y, w / 2)

    def box(self, x1, y1, x2, y2, r=2, fill=False, w=1.8):
        self.draw.rounded_rectangle([v * self.k for v in (x1, y1, x2, y2)], r * self.k,
                                    fill=self.color if fill else None, outline=self.color, width=self.width(w))

    def dot(self, x, y, r=1.2):
        self.draw.ellipse([v * self.k for v in (x - r, y - r, x + r, y + r)], fill=self.color)

    def ring(self, x, y, r, w=1.8):
        self.draw.ellipse([v * self.k for v in (x - r, y - r, x + r, y + r)],
                          outline=self.color, width=self.width(w))

    def arc(self, x, y, r, start, end, w=1.8):
        self.draw.arc([v * self.k for v in (x - r, y - r, x + r, y + r)], start, end,
                      fill=self.color, width=self.width(w))


ICONS = {
    # Devices
    "Phone": lambda p: (p.box(7, 2.5, 17, 21.5, 2.5), p.line((10.5, 18.5), (13.5, 18.5), w=1.5)),
    "Computer": lambda p: (p.box(5, 4.5, 19, 15.5, 1.5), p.line((2.5, 19), (21.5, 19))),
    "Router": lambda p: (p.box(3, 13, 21, 20, 2), p.dot(7, 16.5), p.dot(11, 16.5), p.line((17, 13), (17, 7)),
                         p.arc(17, 7, 3.5, 200, 340, 1.5)),
    "Server": lambda p: (p.box(4, 3.5, 20, 11, 1.5), p.box(4, 13, 20, 20.5, 1.5), p.dot(8, 7.2), p.dot(8, 16.8),
                         p.line((13, 7.2), (16.5, 7.2), w=1.5), p.line((13, 16.8), (16.5, 16.8), w=1.5)),
    "Virtual machine": lambda p: (p.box(3, 3, 15, 15, 2), p.box(9, 9, 21, 21, 2)),
    "Printer": lambda p: (p.box(7, 3, 17, 8, 1), p.box(3, 8, 21, 16.5, 2), p.box(7, 13.5, 17, 21, 1)),
    "TV": lambda p: (p.box(2.5, 4, 21.5, 17, 2), p.line((8, 20.5), (16, 20.5))),
    "Camera": lambda p: (p.ring(12, 10, 7), p.ring(12, 10, 2.6), p.line((8, 21), (16, 21)), p.line((12, 17), (12, 21))),
    "Smart device": lambda p: (p.arc(12, 9.5, 6.5, 130, 50), p.line((9.5, 18), (14.5, 18)), p.line((10.5, 21), (13.5, 21))),
    "Game console": lambda p: (p.box(2, 7, 22, 18, 5), p.line((6, 12.5), (10, 12.5)), p.line((8, 10.5), (8, 14.5)),
                               p.dot(15, 14), p.dot(18, 11)),
    "Unknown": lambda p: (p.ring(12, 12, 9), p.arc(12, 9.8, 2.7, 180, 60), p.line((12, 12.6), (12, 13.8)), p.dot(12, 17)),
    # Pages
    "Traffic": lambda p: p.line((2, 13), (6, 13), (9, 5), (14, 19), (17, 11), (22, 11)),
    "Devices": lambda p: (p.box(2, 4, 15, 14, 1.5), p.box(15.5, 9, 21.5, 20, 1.5), p.line((5, 18), (12, 18))),
    "Security": lambda p: (p.line((12, 2.5), (20, 5.5), (19.5, 13), (12, 21.5), (4.5, 13), (4, 5.5), (12, 2.5)),
                           p.line((8.5, 11.5), (11, 14), (15.5, 9))),
    "Map": lambda p: (p.ring(12, 5, 2.6), p.ring(5, 18, 2.6), p.ring(19, 18, 2.6), p.line((10.8, 7.4), (6.2, 15.6)),
                      p.line((13.2, 7.4), (17.8, 15.6))),
    "Assistant": lambda p: (p.box(3, 4, 21, 16.5, 3), p.line((8, 16.5), (8, 20.5), (12.5, 16.5)), p.dot(8.5, 10.2),
                            p.dot(12, 10.2), p.dot(15.5, 10.2)),
    "History": lambda p: (p.ring(12, 12, 9), p.line((12, 6.5), (12, 12), (16, 14))),
    "Settings": lambda p: [(p.line((3, y), (21, y)), p.dot(x, y, 2.8)) for x, y in ((15, 5.5), (8, 12), (16, 18.5))],
    "Logs": lambda p: [p.line((4, y), (20 if y != 18 else 14, y)) for y in (6, 12, 18)],
}


def icon(name, size, color):
    pen = Pen(size, color)
    ICONS.get(name, ICONS["Unknown"])(pen)
    return pen.image.resize((size, size), Image.LANCZOS)


def badge(name, size, color, back):
    """An icon inside a soft round background"""
    image = Image.new("RGBA", (size * SMOOTH, size * SMOOTH))
    ImageDraw.Draw(image).ellipse((0, 0, size * SMOOTH - 1, size * SMOOTH - 1), fill=back)
    image = image.resize((size, size), Image.LANCZOS)
    inner = round(size * 0.58)
    place = (size - inner) // 2
    image.alpha_composite(icon(name, inner, color), (place, place))
    return image


def dot(size, color):
    image = Image.new("RGBA", (size * SMOOTH, size * SMOOTH))
    ImageDraw.Draw(image).ellipse((0, 0, size * SMOOTH - 1, size * SMOOTH - 1), fill=color)
    return image.resize((size, size), Image.LANCZOS)


def curve(values, width, height, highest):
    """Smooth line through every value. It never goes above or below the real numbers"""
    step = width / max(1, len(values) - 1)
    pieces = max(1, min(16, round(step / 3)))
    points = []
    for index in range(len(values) - 1):
        first, second = values[index], values[index + 1]
        for piece in range(pieces):
            t = piece / pieces
            value = first + (second - first) * t * t * (3 - 2 * t)
            points.append(((index + t) * step, height - value / highest * height))
    points.append((width, height - values[-1] / highest * height))
    return points


def area_chart(size, series, highest, back):
    """Draw filled curves. series is [(values, colour)]"""
    width, height = size
    if width > 2000:  # Big screens: draw at half size, or the window becomes slow
        return area_chart((width // 2, height // 2), series, highest, back).resize(size, Image.BILINEAR)
    k = 2 if width < 1600 else 1
    image = Image.new("RGB", (width, height), back)
    fade = Image.linear_gradient("L").resize((width, height)).point(lambda v: 215 - v * 150 // 255)
    for values, color in series:
        if len(values) < 2:
            continue
        points = curve(values, width * k, (height - 4) * k, highest)
        points = [(x, y + 3 * k) for x, y in points]
        mask = Image.new("L", (width * k, height * k))
        ImageDraw.Draw(mask).polygon([(0, height * k), *points, (width * k, height * k)], fill=255)
        edge = Image.new("L", mask.size)
        ImageDraw.Draw(edge).line(points, fill=255, width=max(2, round(height * k / 160)), joint="curve")
        if k > 1:
            mask, edge = (layer.resize((width, height), Image.LANCZOS) for layer in (mask, edge))
        color = ImageColor.getrgb(color)
        image.paste(color, mask=ImageChops.multiply(mask, fade))
        image.paste(color, mask=edge)
    return image


def gauge(size, share, first, second, track):
    """A half circle split between download and upload"""
    k = SMOOTH
    image = Image.new("RGBA", (size * k, size * k // 2 + 10 * k))
    draw = ImageDraw.Draw(image)
    box = (6 * k, 6 * k, (size - 6) * k, (size - 6) * k)
    thick = round(size * k * 0.06)
    if share is None:
        draw.arc(box, 180, 360, fill=track, width=thick)
    else:
        middle = 180 + 180 * share
        draw.arc(box, 180, 360, fill=second, width=thick)
        draw.arc(box, 180, middle, fill=first, width=thick)
    return image.resize((size, size // 2 + 10), Image.LANCZOS)
