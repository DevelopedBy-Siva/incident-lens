from decimal import Decimal

from shopeasy.checkout import calculate_total
from shopeasy.inventory import reservation_allowed


def test_inventory_reservation_boundary_regression():
    assert reservation_allowed(1, 1)
    assert not reservation_allowed(0, 1)
    assert not reservation_allowed(2, 3)
    assert reservation_allowed(0, 1, reproduce_off_by_one=True)


def test_currency_rounds_line_tax_after_aggregation():
    assert calculate_total(8.75, 3) == Decimal("28.55")
    assert calculate_total(12.50, 1) == Decimal("13.59")


def test_injected_rounding_defect_is_reproducible_for_regression_case():
    correct = calculate_total(8.75, 3)
    faulty = calculate_total(8.75, 3, injected_rounding_defect=True)
    assert correct == Decimal("28.55")
    assert faulty == Decimal("28.56")
    assert faulty - correct == Decimal("0.01")
