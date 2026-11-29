"""Unit selection and numeric coordinates for the Qt charts."""

import math
from dataclasses import dataclass

SI = ("B", "kB", "MB", "GB", "TB", "PB")
IEC = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")


def size_axis(peak, system="SI"):
    """Return one unit and its byte factor for the entire axis."""
    if system in {"B", "bytes"}:
        return "B", 1
    units, base = (IEC, 1024) if system == "IEC" or system in IEC[1:] else (SI, 1000)
    if system in units:
        return system, base ** units.index(system)
    for index in range(len(units) - 1, -1, -1):
        factor = base**index
        if peak >= factor or index == 0:
            return units[index], factor


def tick_text(value):
    if 1e-4 <= value < 1e9:
        return f"{value:,.8f}".rstrip("0").rstrip(".")
    return f"{value:.6g}"


@dataclass(frozen=True)
class NumericAxis:
    start: float
    end: float
    ticks: tuple
    major_grid: tuple
    log: bool = False

    def fraction(self, value):
        if self.log:
            if value <= 0:
                return 0.0
            return (math.log10(value) - math.log10(self.start)) / (
                math.log10(self.end) - math.log10(self.start)
            )
        return value / self.end

    def minor_grid(self, pixels):
        if not self.log:
            return ()
        per_decade = pixels / (math.log10(self.end) - math.log10(self.start))
        if per_decade * math.log10(10 / 9) >= 5:
            multipliers = range(2, 10)
        elif per_decade * math.log10(2) >= 5:
            multipliers = (2, 5)
        else:
            return ()
        minor = (decade * k for decade in self.major_grid for k in multipliers)
        return tuple(
            min(t, self.end) for t in minor if t <= self.end or math.isclose(t, self.end, rel_tol=1e-12)
        )


def linear_axis(peak, intervals, *, integer=False, exact_end=False):
    """Choose regular ticks on a zero-based axis."""
    raw = (peak or 1) / max(1, intervals)
    decade = 10.0 ** math.floor(math.log10(raw))
    choices = (1, 2, 5, 10) if integer else (1, 2, 2.5, 5, 10)
    step = next(multiplier * decade for multiplier in choices if multiplier * decade >= raw)
    if integer:
        step = max(1, step)
    count = max(1, math.ceil(peak / step))
    ticks = tuple(i * step for i in range(count + 1))
    if exact_end and peak > 0:
        ticks = tuple(min(t, peak) for t in ticks if t <= peak or math.isclose(t, peak, rel_tol=1e-12))
        return NumericAxis(0, peak, ticks, ticks)
    return NumericAxis(0, count * step, ticks, ticks)


def logarithmic_axis(smallest, peak, pixels, tick_spacing, *, exact_end=False):
    """Use actual log10 coordinates, adding room below the smallest positive bar."""
    low = math.floor(math.log10(smallest)) - 1 if smallest else 0
    high = max(low + 1, math.ceil(math.log10(peak)) if peak else 1)
    end = peak if exact_end and peak > 0 else 10.0**high
    span = math.log10(end) - low
    stride = max(1, math.ceil(span * tick_spacing / max(1, pixels)))
    powers = tuple(n for n in range(low, high + 1) if 10.0**n <= end)
    labelled = powers[::stride]
    if (powers[-1] - labelled[-1]) * pixels >= tick_spacing * span:
        labelled += (powers[-1],)
    major_grid = tuple(10.0**n for n in powers)
    return NumericAxis(major_grid[0], end, tuple(10.0**n for n in labelled), major_grid, log=True)
