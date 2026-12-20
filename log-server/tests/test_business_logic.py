from decimal import Decimal

from shopeasy.checkout import calculate_total
from shopeasy.inventory import reservation_allowed


def test_inventory_reservation_boundary():
    assert reservation_allowed(1, 1)
    assert not reservation_allowed(0, 1)
    assert not reservation_allowed(2, 3)


def test_currency_rounds_line_tax_after_aggregation():
    assert calculate_total(8.75, 3) == Decimal("28.55")
    assert calculate_total(12.50, 1) == Decimal("13.59")


def test_currency_rounding_uses_decimal_half_up():
    assert calculate_total(8.75, 3) == Decimal("28.55")
    assert calculate_total(0.1, 1) == Decimal("0.11")
