# SafeCAC brand

The mark is a card's contact plate: six contacts in two columns and the centre pad between them, cut apart by straight channels and rounded at the plate's corners. It is filled in three reds that run from light on the left to deep on the right, with the accent, the brand orange, in the centre pad.

## Files

`safecac-mark.svg` is the mark alone, and works on dark or light pages. `safecac-mark-inline.svg` is the same mark cropped to the plate, for setting it in a line of text: on the baseline, as tall as the capitals. `safecac-logo.svg` is the mark with the wordmark, outlined in Bai Jamjuree Bold so it looks the same everywhere; "Safe" is in the light ink, for dark backgrounds. `safecac-logo-on-light.svg` is the same with "Safe" in the dark ink, `#0a0a09`, for light ones. `safecac-icon.svg` and `safecac-icon-512.png` are the app icon, and `safecac.ico` is the same for Windows, at 16 to 256 pixels; `scripts/windows/make-icon.py` draws it. `safecac-favicon.svg` is the same drawing for browser tabs; it holds up at 16 px.

## Drawing

The plate is 20 by 16 on a 24 grid, with a 2.5 corner radius. The channels are 1.25 wide. The left contacts are `#ffa585`, the centre pad `#ff6a3d` and the right contacts `#d4441a`.

## Sizes and space

Set the mark at 28 beside the wordmark and at 96 as a hero. Keep a quarter of the mark's width clear on every side. The app icon is a full-bleed `#0a0a09` tile with the mark scaled to 80%.

## Wordmark

The name is always "SafeCAC", in mixed case, set in Bai Jamjuree Bold, tracked tight (-0.01 em) and outlined in the lockup, with "Safe" in the ink and "CAC" in the middle red, `#ff6a3d`. Its capitals stand exactly as tall as the plate: at 28 the name sits 10 from the mark. Never set it in capitals or in another face, never swap its two colours, and never recolour, reorder, outline, tilt or animate the mark.

## Type and colour

The website uses Geist for text and Geist Mono for labels and data, both under the SIL Open Font License; the site ships its own copies in `site/fonts`.

The logo is all red: the three reds of the mark, and "CAC" in the middle one, `#ff6a3d`, which is Fox One's orange. The buttons are the same orange, with dark lettering: every filled button, whether it starts something free ("Start free", "Open the sandbox") or asks for something ("Request pilot", reserving a kit). On the orange band a filled button turns black, with orange lettering. A button that only moves around the page ("See the kits", "See how it works") is outlined, and each group of buttons has at most one filled. Status keeps Fox One's green for "working".
