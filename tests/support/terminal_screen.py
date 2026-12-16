"""Draws the screen a terminal is left showing once a program has written to it, the colour kept with each
character."""
import re

_SEQUENCE = re.compile(r"\x1b\[([0-9;]*)([A-Za-z])")


def _row(screen: list[list], row: int) -> list:
    while len(screen) <= row:
        screen.append([])
    return screen[row]


def final_screen(written: bytes) -> list[str]:
    """Draw the lines a terminal is left showing. Takes what the program wrote. Returns each line, a colour written
    where it changes, trailing empty lines left out."""
    text, screen, row, column, colour, place = written.decode("utf-8"), [[]], 0, 0, "", 0
    while place < len(text):
        found = _SEQUENCE.match(text, place)
        if found:
            number, kind = found.group(1), found.group(2)
            if kind == "A":
                row = max(0, row - int(number or 1))
            elif kind == "J":
                del _row(screen, row)[column:]
                del screen[row + 1:]
            elif kind == "K":
                del _row(screen, row)[column:]
            elif kind == "m":
                colour = "" if number in ("", "0") else f"\x1b[{number}m"
            place = found.end()
            continue
        character = text[place]
        place += 1
        if character == "\r":
            column = 0
        elif character == "\n":
            row, column = row + 1, 0
            _row(screen, row)
        else:
            line = _row(screen, row)
            line.extend([("", " ")] * (column - len(line)))
            if column < len(line):
                line[column] = (colour, character)
            else:
                line.append((colour, character))
            column += 1
    lines = []
    for cells in screen:
        drawn, current = "", ""
        for cell_colour, character in cells:
            if cell_colour != current:
                drawn += cell_colour or "\x1b[0m"
                current = cell_colour
            drawn += character
        lines.append(drawn + ("\x1b[0m" if current else ""))
    while lines and not lines[-1]:
        lines.pop()
    return lines
