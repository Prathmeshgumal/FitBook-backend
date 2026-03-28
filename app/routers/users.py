from fastapi import APIRouter, Depends

from app.dependencies import get_current_user
from app.models.schemas import UserResponse

router = APIRouter(
    prefix="/users",
    tags=["Users"],
    dependencies=[Depends(get_current_user)],  # every route in this router is authenticated
)


@router.get("/me", response_model=UserResponse, summary="Get current user profile")
async def get_me(current_user: dict = Depends(get_current_user)):
    return UserResponse(
        id=str(current_user["id"]),
        full_name=current_user["full_name"],
        email=current_user["email"],
        phone=current_user["phone"],
        is_email_verified=current_user["is_email_verified"],
        is_active=current_user["is_active"],
    )
