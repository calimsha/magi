"""Typed accounts: the identity an attempt gave, a credential names and a chain hop gave, as one value beside the
free text that describes it (`Account`, `named`, `key`).

An account is a name, an optional realm and an optional kind (`user`, `service`, `machine`, `local`, `app`). Its key
is the name in lower case without its realm: two accounts of one name in two realms share a key. `named` reads a text
that is one account (`REALM\\name`, `name@realm` or `name`), None for text the model refuses (a blank, a control
character, a value over the bound, or a malformed realm). A name or realm is one bounded line; spaces inside one are
allowed (`NT AUTHORITY\\SYSTEM`, `NETWORK SERVICE`)."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

AccountKind = Literal["user", "service", "machine", "local", "app"]
ACCOUNT_MAX = 200                 # characters of one account name or realm, a key of the access records


def _shape(part: Any, label: str) -> Any:
    """One account part: a single bounded line, no `\\`, `@` or `|`; outer spaces dropped, inner spaces kept."""
    if not isinstance(part, str):
        return part
    s = part.strip()
    if not s:
        raise ValueError(f"{label} is empty — give one account name")
    if len(s) > ACCOUNT_MAX:
        raise ValueError(f"{label} is {len(s)} characters; the limit is {ACCOUNT_MAX}")
    if any(ch in "\r\n\t" or ord(ch) < 32 or ord(ch) == 127 for ch in s):
        raise ValueError(f"{label} is no single line — give one account name on one line")
    if any(ch in s for ch in "\\@|"):
        raise ValueError(f"{label} holds `\\`, `@` or `|` — give one account as `REALM\\\\name`, `name@realm` or `name`")
    return s


class Account(BaseModel):
    """One account identity: `name`, an optional `realm` (its domain) and an optional `kind`."""
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, description="the account name, without its realm")
    realm: str | None = Field(default=None, min_length=1, description="its domain, NetBIOS or DNS, when known")
    kind: AccountKind | None = Field(default=None, description="user, service, machine, local or app when known")

    @model_validator(mode="before")
    @classmethod
    def _split(cls, data: Any) -> Any:
        """A `\\` or `@` inside `name` becomes `realm` when no realm is given; with a realm given it is refused."""
        if not isinstance(data, dict):
            return data
        out = dict(data)
        name, realm = out.get("name"), out.get("realm")
        if isinstance(name, str):
            s = name.strip()
            if "\\" in s or "@" in s:
                if realm is not None:
                    raise ValueError("an account carries its realm once — in `realm` or in `name`, not both")
                if "\\" in s and "@" in s:
                    raise ValueError("an account is `REALM\\\\name`, `name@realm` or `name`")
                if "\\" in s:
                    realm_part, _, name_part = s.rpartition("\\")
                else:
                    name_part, _, realm_part = s.partition("@")
                out["name"], out["realm"] = name_part, realm_part
        return out

    @field_validator("name", "realm")
    @classmethod
    def _valid_part(cls, v: Any, info: Any) -> Any:
        return _shape(v, info.field_name or "account")

    @property
    def text(self) -> str:
        """The account as a `record_*` or a brief shows it: `REALM\\name`, else `name`."""
        return f"{self.realm}\\{self.name}" if self.realm else self.name


def named(text: str) -> Account | None:
    """`text` as one account (`REALM\\name`, `name@realm` or `name`); None when the model refuses it."""
    if not isinstance(text, str):
        return None
    s = text.strip()
    if not s:
        return None
    try:
        return Account(name=s)
    except ValidationError:
        return None


def key(account: Account | str) -> str:
    """An account's key: its name in lower case without its realm (`DOMAIN\\user` and `user@domain` are `user`)."""
    if isinstance(account, str):
        parsed = named(account)
        if parsed is None:
            return account.strip().rsplit("\\", 1)[-1].split("@", 1)[0].strip().lower()
        account = parsed
    return account.name.strip().lower()
