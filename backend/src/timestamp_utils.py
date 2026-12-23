"""Reusable, deterministic timestamp parsing for NETRAXIS network-flow records.

Supports:
- Native pandas/numpy datetime64 columns (timezone-aware values normalized to UTC-naive).
- 12-digit compact `YYMMDDHHMMSS` timestamps (int, float like `260910080405.0`, or string).
- 14-digit compact `YYYYMMDDHHMMSS` timestamps (int, float, or string).
- Valid 10-digit Unix epoch seconds and 13-digit Unix epoch milliseconds (1990-2100).
- ISO 8601 strings (including trailing `Z` or explicit offsets) and common datetime formats.

Invalid values (including impossible calendar dates like `261345999999` or
arbitrary small integers like `12345`) are safely converted to `NaT` rather than
silently misinterpreted as `1970-01-01` epoch nanoseconds.
"""

from __future__ import annotations

import re
from typing import Any

import numpy as np
import pandas as pd

_COMPACT_12_RE = re.compile(r"^\d{12}$")
_COMPACT_14_RE = re.compile(r"^\d{14}$")
_EPOCH_10_RE = re.compile(r"^\d{10}$")
_EPOCH_13_RE = re.compile(r"^\d{13}$")
_TRAILING_DOT_ZERO_RE = re.compile(r"^(\d+)\.0+$")
_ONLY_DIGITS_RE = re.compile(r"^\d+$")

_MIN_VALID_EPOCH_S = 631152000      # 1990-01-01T00:00:00Z
_MAX_VALID_EPOCH_S = 4102444800     # 2100-01-01T00:00:00Z
_MIN_VALID_EPOCH_MS = _MIN_VALID_EPOCH_S * 1000
_MAX_VALID_EPOCH_MS = _MAX_VALID_EPOCH_S * 1000


def _strip_tz_to_utc_naive(series: pd.Series) -> pd.Series:
    if isinstance(series.dtype, pd.DatetimeTZDtype):
        return series.dt.tz_convert("UTC").dt.tz_localize(None)
    return series.astype("datetime64[ns]")


def _clean_numeric_token(raw: str) -> str:
    text = raw.strip()
    match = _TRAILING_DOT_ZERO_RE.match(text)
    if match:
        return match.group(1)
    return text


def _parse_single_string(text: str) -> pd.Timestamp:
    token = _clean_numeric_token(text)
    if not token:
        return pd.NaT
    if _COMPACT_12_RE.match(token):
        return pd.to_datetime(token, format="%y%m%d%H%M%S", errors="coerce")
    if _COMPACT_14_RE.match(token):
        return pd.to_datetime(token, format="%Y%m%d%H%M%S", errors="coerce")
    if _EPOCH_10_RE.match(token):
        val = int(token)
        if _MIN_VALID_EPOCH_S <= val <= _MAX_VALID_EPOCH_S:
            return pd.to_datetime(val, unit="s", utc=True).tz_localize(None)
        return pd.NaT
    if _EPOCH_13_RE.match(token):
        val = int(token)
        if _MIN_VALID_EPOCH_MS <= val <= _MAX_VALID_EPOCH_MS:
            return pd.to_datetime(val, unit="ms", utc=True).tz_localize(None)
        return pd.NaT
    if _ONLY_DIGITS_RE.match(token):
        # Reject ambiguous bare integers instead of letting pandas interpret them as epoch nanoseconds.
        return pd.NaT
    parsed = pd.to_datetime(token, errors="coerce", utc=False)
    if pd.isna(parsed):
        return pd.NaT
    if getattr(parsed, "tzinfo", None) is not None:
        return parsed.tz_convert("UTC").tz_localize(None)
    return parsed


def parse_single_timestamp(value: Any) -> pd.Timestamp:
    """Parse one timestamp value safely into a timezone-naive UTC `pd.Timestamp` or `pd.NaT`."""
    if value is None or (isinstance(value, float) and np.isnan(value)):
        return pd.NaT
    if isinstance(value, pd.Timestamp):
        if pd.isna(value):
            return pd.NaT
        return value.tz_convert("UTC").tz_localize(None) if value.tzinfo is not None else value
    if isinstance(value, (bool, np.bool_)):
        return pd.NaT
    if isinstance(value, (int, np.integer)):
        return _parse_single_string(str(int(value)))
    if isinstance(value, (float, np.floating)):
        if not np.isfinite(value):
            return pd.NaT
        if float(value).is_integer():
            return _parse_single_string(str(int(value)))
        return pd.NaT
    try:
        if pd.isna(value):
            return pd.NaT
    except (TypeError, ValueError):
        pass
    return _parse_single_string(str(value))


def parse_timestamps(values: pd.Series | Any) -> pd.Series:
    """Vectorized, format-aware timestamp parser returning UTC-naive `datetime64[ns]`.

    Uses fast vectorized parsing for homogeneous numeric (`YYMMDDHHMMSS`,
    `YYYYMMDDHHMMSS`, Unix s/ms) and string columns, and safe per-format
    handling for mixed columns. Invalid entries always become `NaT`.
    """
    if isinstance(values, pd.Series):
        series = values
    else:
        series = pd.Series(values)

    if len(series) == 0:
        return pd.Series(pd.DatetimeIndex([], dtype="datetime64[ns]"), index=series.index)

    # Fast path 1: already datetime64 (tz-aware or tz-naive)
    if pd.api.types.is_datetime64_any_dtype(series.dtype):
        return _strip_tz_to_utc_naive(series)

    # Fast path 2: integer or float column (e.g. pandas read 260910080405 as int64/float64!)
    if pd.api.types.is_numeric_dtype(series.dtype):
        result = pd.Series(pd.NaT, index=series.index, dtype="datetime64[ns]")
        num = pd.to_numeric(series, errors="coerce")
        valid_mask = num.notna() & np.isfinite(num.to_numpy(dtype=np.float64, na_value=np.nan))
        if not valid_mask.any():
            return result
        int_vals = num.loc[valid_mask].to_numpy(dtype=np.float64)
        # Only exact integer-valued numbers can represent compact timestamps or epoch s/ms.
        is_whole = np.floor(int_vals) == int_vals
        whole_idx = series.index[valid_mask][is_whole]
        if len(whole_idx) == 0:
            return result
        whole_ints = num.loc[whole_idx].astype("int64")

        m12 = whole_ints.between(100_000_000_000, 999_999_999_999)
        if m12.any():
            idx12 = whole_idx[m12.to_numpy()]
            result.loc[idx12] = pd.to_datetime(
                whole_ints.loc[idx12].astype(str),
                format="%y%m%d%H%M%S",
                errors="coerce",
            )

        m14 = whole_ints.between(10_000_000_000_000, 99_999_999_999_999)
        if m14.any():
            idx14 = whole_idx[m14.to_numpy()]
            result.loc[idx14] = pd.to_datetime(
                whole_ints.loc[idx14].astype(str),
                format="%Y%m%d%H%M%S",
                errors="coerce",
            )

        m10 = whole_ints.between(_MIN_VALID_EPOCH_S, _MAX_VALID_EPOCH_S)
        if m10.any():
            idx10 = whole_idx[m10.to_numpy()]
            parsed10 = pd.to_datetime(whole_ints.loc[idx10], unit="s", utc=True, errors="coerce")
            result.loc[idx10] = _strip_tz_to_utc_naive(parsed10)

        m13 = whole_ints.between(_MIN_VALID_EPOCH_MS, _MAX_VALID_EPOCH_MS)
        if m13.any():
            idx13 = whole_idx[m13.to_numpy()]
            parsed13 = pd.to_datetime(whole_ints.loc[idx13], unit="ms", utc=True, errors="coerce")
            result.loc[idx13] = _strip_tz_to_utc_naive(parsed13)

        return result

    # String / object / mixed column: strip trailing .0 on numeric strings, dispatch by pattern
    result = pd.Series(pd.NaT, index=series.index, dtype="datetime64[ns]")
    non_null = series.notna()
    if not non_null.any():
        return result

    text = series.loc[non_null].astype(str).str.strip()
    text = text.str.replace(_TRAILING_DOT_ZERO_RE, r"\1", regex=True)

    is_12 = text.str.match(_COMPACT_12_RE)
    if is_12.any():
        idx = text.index[is_12.to_numpy()]
        result.loc[idx] = pd.to_datetime(text.loc[idx], format="%y%m%d%H%M%S", errors="coerce")

    is_14 = text.str.match(_COMPACT_14_RE)
    if is_14.any():
        idx = text.index[is_14.to_numpy()]
        result.loc[idx] = pd.to_datetime(text.loc[idx], format="%Y%m%d%H%M%S", errors="coerce")

    is_10 = text.str.match(_EPOCH_10_RE)
    if is_10.any():
        idx = text.index[is_10.to_numpy()]
        vals = pd.to_numeric(text.loc[idx], errors="coerce")
        valid = vals.between(_MIN_VALID_EPOCH_S, _MAX_VALID_EPOCH_S)
        if valid.any():
            vidx = idx[valid.to_numpy()]
            result.loc[vidx] = _strip_tz_to_utc_naive(
                pd.to_datetime(vals.loc[vidx], unit="s", utc=True, errors="coerce")
            )

    is_13 = text.str.match(_EPOCH_13_RE)
    if is_13.any():
        idx = text.index[is_13.to_numpy()]
        vals = pd.to_numeric(text.loc[idx], errors="coerce")
        valid = vals.between(_MIN_VALID_EPOCH_MS, _MAX_VALID_EPOCH_MS)
        if valid.any():
            vidx = idx[valid.to_numpy()]
            result.loc[vidx] = _strip_tz_to_utc_naive(
                pd.to_datetime(vals.loc[vidx], unit="ms", utc=True, errors="coerce")
            )

    is_digits_only = text.str.match(_ONLY_DIGITS_RE)
    remaining_mask = ~(is_12 | is_14 | is_10 | is_13 | is_digits_only)
    if remaining_mask.any():
        ridx = text.index[remaining_mask.to_numpy()]
        rem = text.loc[ridx]
        # Fast path for standard ISO/datetime strings (handles 'Z' and timezone offsets cleanly)
        parsed = pd.to_datetime(rem, errors="coerce", utc=True)
        if parsed.notna().any():
            result.loc[ridx] = _strip_tz_to_utc_naive(parsed)
        still_nat = parsed.isna()
        if still_nat.any():
            fidx = ridx[still_nat.to_numpy()]
            # Fallback for non-ISO standard formats (e.g., mixed locale/slash strings)
            fallback = pd.to_datetime(rem.loc[fidx], format="mixed", errors="coerce", utc=True)
            result.loc[fidx] = _strip_tz_to_utc_naive(fallback)

    return result
