#!/usr/bin/env python3
"""Do one thing main's live output does on this process's own standard streams, named by the JSON
request in the first argument. The requests are the ones saw-present's `live_output_probe` takes."""
import json
import sys
import time

from stayawake.utils import streaming
from stayawake.utils.progress_events import covering, current
from stayawake.utils.terminal import color_level, supports_color

UNFINISHED = 2


def run_operation(operation: list) -> None:
    """Run one progress-event operation on the run's events."""
    events, name = current(), operation[0]
    if name == "start":
        events.start(operation[1])
    elif name == "step":
        events.step(operation[1], operation[2], index=operation[3], of=operation[4])
    elif name == "target":
        events.target(operation[1], index=operation[2], of=operation[3])
    elif name == "plan":
        events.plan(operation[1], files=operation[2], size=operation[3], commits=operation[4], workers=operation[5],
                    estimate_seconds=operation[6], budget_seconds=operation[7])
    elif name == "progress":
        events.progress(operation[1], phase=operation[2], done=operation[3], total=operation[4])
    elif name == "done":
        events.done(operation[1])


def main() -> None:
    request = json.loads(sys.argv[1])
    streaming.ask_for_live_output(request.get("on", False))
    off, progress = request.get("off", False), request.get("progress", False)
    action = request["action"]
    if action == "colour":
        print(" ".join(f"{int(color_level(stream))} {supports_color(stream)}" for stream in (sys.stdout, sys.stderr)))
    elif action == "live":
        print(streaming.stream_enabled(sys.stdout, force_off=off), streaming.stream_enabled(sys.stderr, force_off=off))
    elif action == "report":
        streaming.Streamer(enabled=streaming.stream_enabled(sys.stdout, force_off=off)).line(request["text"])
    elif action == "spinner":
        def work() -> int:
            current().start(steps=request.get("of"))
            with streaming.status(request["label"], enabled=streaming.stream_enabled(sys.stderr, force_off=off),
                                  index=request.get("index"), of=request.get("of")):
                time.sleep(request["seconds"])
            return 0
        covering("audit", progress, work, unfinished=UNFINISHED)
        print("finished")
    elif action == "events":
        def work() -> int:
            for operation in request["ops"]:
                run_operation(operation)
            if request["returns"] == "raises":
                raise RuntimeError("raised")
            return request["returns"]
        try:
            print(f"returned {covering(request['command'], progress, work, unfinished=UNFINISHED)}")
        except RuntimeError:
            print("raised")


if __name__ == "__main__":
    main()
