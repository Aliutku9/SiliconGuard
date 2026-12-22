import json
from collections import deque


class Invalid(ValueError):
    pass


def unique(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise Invalid("Duplicate key")
    return obj


def reject(value):
    raise Invalid("Non-finite number")


def validate(raw):
    try:
        obj = json.loads(raw.decode("utf8"), object_pairs_hook=unique, parse_constant=reject)
        if type(obj) != dict or obj.keys() != {"vectors", "rationale"}:
            raise Invalid("Invalid fields")
        v, reason = obj["vectors"], obj["rationale"]
        if type(reason) != str or not 1 <= len(reason) <= 500:
            raise Invalid("Invalid rationale")
        reason.encode("utf8")
        if type(v) != list or len(v) != 24:
            raise Invalid("Expected 24 cycles")
        for row in v:
            if type(row) != dict or row.keys() != {"reset", "wr_en", "rd_en", "din"}:
                raise Invalid("Invalid vector")
            for key, value in row.items():
                if type(value) != int or not 0 <= value <= (65535 if key == "din" else 1):
                    raise Invalid("Invalid integer")
        return v
    except (ValueError, RecursionError) as exc:
        raise Invalid("Invalid suite") from exc


def model(vectors):
    queue = deque()
    dout = 0
    for row in vectors:
        reset = row["reset"]
        write = bool(not reset and row["wr_en"] and len(queue) < 7)
        read = bool(not reset and row["rd_en"] and queue)
        if reset:
            queue.clear()
            dout = 0
        if read:
            dout = queue.popleft()
        if write:
            queue.append(row["din"])
        yield (int(not queue), int(len(queue) == 7), dout), (write, read)
