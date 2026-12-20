"""Seed E-Commerce App routes (/shop/...) protected by ConsentGuardMiddleware.
Guidance only, not legal advice.
"""

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request

from app.config import GUIDANCE_LABEL
from app.db import get_connection, read_json_profile

router = APIRouter(prefix="/shop", tags=["Seed E-Commerce App"])


@router.get("/users")
def list_shop_users(
    request: Request,
    limit: int = Query(default=20, ge=1, le=100),
    export: bool = Query(default=False),
) -> dict[str, Any]:
    """List users from the e-commerce app (also supports ?export=true for bulk export demo)."""
    conn = get_connection()
    try:
        rows = conn.execute(
            """
            SELECT user_id, name, email, phone, address, is_erased, erased_at
            FROM users
            ORDER BY user_id
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        users = [dict(r) for r in rows]
        request.state.cg_access = {
            "user_ids": [u["user_id"] for u in users],
            "fields": ["name", "email", "phone", "address"],
            "row_count": len(users),
            "is_export": export,
        }
        return {
            "guidance_notice": GUIDANCE_LABEL,
            "count": len(users),
            "is_export": export,
            "users": users,
        }
    finally:
        conn.close()


@router.get("/users/{user_id}")
def get_shop_user(request: Request, user_id: str) -> dict[str, Any]:
    """Fetch a single e-commerce user, their orders, and Layer-2 JSON profile."""
    conn = get_connection()
    try:
        user = conn.execute(
            "SELECT * FROM users WHERE user_id = ?", (user_id,)
        ).fetchone()
        if user is None:
            raise HTTPException(status_code=404, detail=f"User {user_id} not found")

        orders = conn.execute(
            "SELECT * FROM orders WHERE user_id = ? ORDER BY created_at DESC",
            (user_id,),
        ).fetchall()
        json_profile = read_json_profile(user_id)

        request.state.cg_access = {
            "user_ids": [user_id],
            "fields": ["name", "email", "phone", "address"],
            "row_count": 1,
            "is_export": False,
        }
        return {
            "guidance_notice": GUIDANCE_LABEL,
            "user": dict(user),
            "orders": [dict(o) for o in orders],
            "json_profile": json_profile,
        }
    finally:
        conn.close()


@router.post("/users/{user_id}/send-promo")
def send_promo_email(request: Request, user_id: str) -> dict[str, Any]:
    """Send a promotional email (requires email/marketing consent via middleware)."""
    conn = get_connection()
    try:
        user = conn.execute(
            "SELECT user_id, name, email FROM users WHERE user_id = ?", (user_id,)
        ).fetchone()
        if user is None:
            raise HTTPException(status_code=404, detail=f"User {user_id} not found")

        request.state.cg_access = {
            "user_ids": [user_id],
            "fields": ["email", "name"],
            "row_count": 1,
            "is_export": False,
        }
        return {
            "guidance_notice": GUIDANCE_LABEL,
            "status": "sent",
            "action": "send_promo_email",
            "user_id": user_id,
            "recipient_email": user["email"],
            "subject": f"Special Weekend Offer for {user['name']}!",
            "sent_at": datetime.now(timezone.utc).isoformat(),
        }
    finally:
        conn.close()


@router.post("/users/{user_id}/send-order-update")
def send_order_update(request: Request, user_id: str) -> dict[str, Any]:
    """Send a transactional order update (requires email/order_updates consent)."""
    conn = get_connection()
    try:
        user = conn.execute(
            "SELECT user_id, email FROM users WHERE user_id = ?", (user_id,)
        ).fetchone()
        if user is None:
            raise HTTPException(status_code=404, detail=f"User {user_id} not found")

        request.state.cg_access = {
            "user_ids": [user_id],
            "fields": ["email"],
            "row_count": 1,
            "is_export": False,
        }
        return {
            "guidance_notice": GUIDANCE_LABEL,
            "status": "sent",
            "action": "send_order_update",
            "user_id": user_id,
            "recipient_email": user["email"],
            "sent_at": datetime.now(timezone.utc).isoformat(),
        }
    finally:
        conn.close()


@router.post("/users/{user_id}/delivery-sms")
def send_delivery_sms(request: Request, user_id: str) -> dict[str, Any]:
    """Send a delivery SMS (requires phone/delivery consent)."""
    conn = get_connection()
    try:
        user = conn.execute(
            "SELECT user_id, phone FROM users WHERE user_id = ?", (user_id,)
        ).fetchone()
        if user is None:
            raise HTTPException(status_code=404, detail=f"User {user_id} not found")

        request.state.cg_access = {
            "user_ids": [user_id],
            "fields": ["phone"],
            "row_count": 1,
            "is_export": False,
        }
        return {
            "guidance_notice": GUIDANCE_LABEL,
            "status": "sent",
            "action": "delivery_sms",
            "user_id": user_id,
            "recipient_phone": user["phone"],
            "sent_at": datetime.now(timezone.utc).isoformat(),
        }
    finally:
        conn.close()


@router.post("/users/{user_id}/track-location")
def track_location(request: Request, user_id: str) -> dict[str, Any]:
    """Record location analytics ping (requires location/analytics consent)."""
    request.state.cg_access = {
        "user_ids": [user_id],
        "fields": ["location_ping"],
        "row_count": 1,
        "is_export": False,
    }
    return {
        "guidance_notice": GUIDANCE_LABEL,
        "status": "recorded",
        "action": "track_location",
        "user_id": user_id,
        "recorded_at": datetime.now(timezone.utc).isoformat(),
    }
