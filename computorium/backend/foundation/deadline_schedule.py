"""The shared Beat polls this single owner definition."""
SWEEP = "holon.computorium.sweep_expired_attempts.v1"
SWEEP_SECONDS = 20


def beat_schedule():
    return {
        "computorium-deadline-sweep-v1": {
            "task": SWEEP, "schedule": SWEEP_SECONDS,
            "options": {"time_limit": 25, "soft_time_limit": 20},
        },
    }
