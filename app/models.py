from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


def _strip_nonempty(value: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("Value must not be blank")
    return cleaned


PolicyClassification = Literal["public", "procurement", "finance", "internal"]


class Request(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sku: str = Field(pattern=r"^[A-Z][0-9]{3}$")
    quantity: int = Field(gt=0, le=1000000, strict=True)
    budget_cents: int = Field(ge=0, le=100000000000, strict=True)
    deadline_days: int = Field(gt=0, le=365, strict=True)


class TextRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=5, max_length=1000)


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["approve", "reject"]
    reason: str = Field(min_length=3, max_length=500)


class TokenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    api_key: str = Field(min_length=4, max_length=256)


class ProductCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sku: str = Field(pattern=r"^[A-Z][0-9]{3}$")
    name: str = Field(min_length=2, max_length=120)
    stock: int = Field(ge=0, le=10000000, strict=True)

    @field_validator("name")
    @classmethod
    def check_name(cls, v: str) -> str:
        return _strip_nonempty(v)


class ProductUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=2, max_length=120)
    stock: int = Field(ge=0, le=10000000, strict=True)

    @field_validator("name")
    @classmethod
    def check_name(cls, v: str) -> str:
        return _strip_nonempty(v)


class SupplierCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sku: str = Field(pattern=r"^[A-Z][0-9]{3}$")
    supplier: str = Field(min_length=2, max_length=120)
    unit_cents: int = Field(gt=0, le=1000000000, strict=True)
    lead_days: int = Field(gt=0, le=365, strict=True)
    capacity: int = Field(ge=0, le=10000000, strict=True)
    approved: bool = Field(strict=True)

    @field_validator("supplier")
    @classmethod
    def check_supplier(cls, v: str) -> str:
        return _strip_nonempty(v)


class SupplierUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    unit_cents: int = Field(gt=0, le=1000000000, strict=True)
    lead_days: int = Field(gt=0, le=365, strict=True)
    capacity: int = Field(ge=0, le=10000000, strict=True)
    approved: bool = Field(strict=True)


class PolicyCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[A-Z]{2,8}-[0-9]{2,4}$")
    title: str = Field(min_length=2, max_length=120)
    text: str = Field(min_length=10, max_length=2000)
    classification: PolicyClassification = "public"

    @field_validator("title", "text")
    @classmethod
    def check_text(cls, v: str) -> str:
        return _strip_nonempty(v)


class PolicyUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=2, max_length=120)
    text: str = Field(min_length=10, max_length=2000)
    classification: PolicyClassification | None = None

    @field_validator("title", "text")
    @classmethod
    def check_text(cls, v: str) -> str:
        return _strip_nonempty(v)


class CsvImportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    csv_text: str = Field(min_length=1, max_length=200000)
    mode: Literal["skip", "upsert"] = "skip"
