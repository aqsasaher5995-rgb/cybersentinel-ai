from fastapi import APIRouter, Depends, HTTPException

from app import store
from app.alerts import notifier
from app.auth.deps import get_current_user, require_admin
from app.core import config

router = APIRouter(prefix="/alerts")


@router.get("/channels", dependencies=[Depends(get_current_user)])
def alert_channels():
    return {"channels": notifier.channels(), "min_risk": config.ALERT_MIN_RISK,
            "cooldown_seconds": config.ALERT_COOLDOWN_SECONDS}


@router.get("/history", dependencies=[Depends(get_current_user)])
def alert_history():
    return store.all("notification", 100)


@router.post("/test", dependencies=[Depends(require_admin)])
def alert_test():
    if not notifier.channels():
        raise HTTPException(400, "No alert channel is set up. Add Telegram or SMTP settings to the .env file.")
    return {"results": notifier.send_test()}
