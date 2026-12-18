from pydantic import BaseModel, Field, ConfigDict
from typing import Literal

class Request(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sku: str = Field(pattern=r"^[A-Z][0-9]{3}$")
    quantity: int = Field(gt=0, le=1000000, strict=True)
    budget_cents: int = Field(ge=0, le=100000000000, strict=True)
    deadline_days: int = Field(gt=0, le=365, strict=True)

class TextRequest(BaseModel):
    text: str = Field(min_length=5, max_length=1000)

class Decision(BaseModel):
    action: Literal["approve", "reject"]
    reason: str = Field(min_length=3, max_length=500)
