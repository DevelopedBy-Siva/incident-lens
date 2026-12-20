import random
import os

from locust import HttpUser, between, events, task


@events.test_start.add_listener
def seed_workload(environment, **_kwargs):
    seed = os.getenv("LOCUST_RANDOM_SEED")
    if seed is not None:
        random.seed(int(seed))


class ShopEasyCustomer(HttpUser):
    wait_time = between(float(os.getenv("LOCUST_WAIT_MIN_SECONDS", "1.0")), float(os.getenv("LOCUST_WAIT_MAX_SECONDS", "2.0")))

    @task(5)
    def place_order(self):
        sku, quantity = random.choice([("SKU-COFFEE", 1), ("SKU-COFFEE", 2), ("SKU-MUG", 1), ("SKU-MUG", 3), ("SKU-TEA", 1), ("SKU-TEA", 2)])
        with self.client.post("/checkout", json={"sku": sku, "quantity": quantity}, name="POST /checkout", catch_response=True) as response:
            if response.status_code not in (200, 202, 409, 503):
                response.failure(f"unexpected status {response.status_code}")

    @task(1)
    def browse_product(self):
        self.client.get(f"/products/{random.choice(['SKU-COFFEE', 'SKU-MUG', 'SKU-TEA'])}", name="GET /products/{sku}")

    @task(1)
    def search_catalog(self):
        self.client.get("/products", params={"query": "coffee beans", "limit": 25}, name="GET /products search")
