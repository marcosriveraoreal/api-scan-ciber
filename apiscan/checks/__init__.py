"""Registro central de comprobaciones."""
from .transport import (TransportSecurityCheck, SecurityHeadersCheck,
                        CorsCheck, HttpMethodsCheck)
from .auth import UnauthenticatedAccessCheck, JwtNoneAlgCheck
from .access_control import BolaCheck, BflaCheck
from .injection import InjectionCheck, ErrorDisclosureCheck
from .mass_assignment import MassAssignmentCheck
from .resilience import RateLimitCheck, MalformedPayloadCheck, LargePayloadCheck

ALL_CHECKS = [
    TransportSecurityCheck(),
    SecurityHeadersCheck(),
    CorsCheck(),
    HttpMethodsCheck(),
    UnauthenticatedAccessCheck(),
    JwtNoneAlgCheck(),
    BolaCheck(),
    BflaCheck(),
    ErrorDisclosureCheck(),
    InjectionCheck(),
    MassAssignmentCheck(),
    RateLimitCheck(),
    MalformedPayloadCheck(),
    LargePayloadCheck(),
]
