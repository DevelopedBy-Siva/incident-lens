import random

from locust import HttpUser, between, task


class ShopEasyCustomer(HttpUser):
    wait_time = between(0.3, 1.2)

    @task(5)
    def place_order(self):
        sku, quantity = random.choice([("SKU-COFFEE", 1), ("SKU-MUG", 3), ("SKU-TEA", 2)])
        with self.client.post("/checkout", json={"sku": sku, "quantity": quantity}, name="POST /checkout", catch_response=True) as response:
            if response.status_code not in (200, 409, 503):
                response.failure(f"unexpected status {response.status_code}")

    @task(1)
    def browse_product(self):
        self.client.get(f"http://inventory:8003/products/{random.choice(['SKU-COFFEE', 'SKU-MUG', 'SKU-TEA'])}", name="GET /products/{sku}")
