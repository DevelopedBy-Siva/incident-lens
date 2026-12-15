import React, { useState } from "react";
import { useNavigate, Link } from "react-router-dom";
import { authAPI, notifyAuthenticated } from "../services/api";
import { AlertCircle } from "lucide-react";
import Brand from "./Brand";

function Login() {
  const navigate = useNavigate();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const [formData, setFormData] = useState({
    name: "",
    password: "",
  });

  const handleChange = (e) => {
    const { name, value } = e.target;
    setFormData((prev) => ({ ...prev, [name]: value }));
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    setLoading(true);

    try {
      const response = await authAPI.login(formData);
      const { access_token, project } = response.data;

      localStorage.setItem("token", access_token);
      localStorage.setItem("project", JSON.stringify(project));
      notifyAuthenticated();

      navigate("/dashboard");
    } catch (err) {
      setError(
        err.response?.data?.detail ||
          "Login failed. Please check your credentials.",
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="auth-shell min-h-screen flex items-center justify-center p-6 relative">
      <Brand
        to="/login"
        className="absolute left-6 top-6 sm:left-8 sm:top-8"
      />
      <div className="w-full max-w-sm">
        <div className="text-center mb-7">
          <h1 className="text-2xl font-semibold tracking-[-0.025em] text-google-text mb-2">
            Login
          </h1>
          <p className="text-sm text-google-muted">
            Monitor and investigate incidents.
          </p>
        </div>

        {error && (
          <div className="mb-6 p-4 bg-red-950/40 border border-google-red/30 rounded-lg flex items-start">
            <AlertCircle
              className="text-google-red mr-3 flex-shrink-0"
              size={20}
            />
            <p className="text-google-red text-sm">{error}</p>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-6">
          <div>
            <label className="block text-sm font-normal text-google-muted mb-2">
              Project Name
            </label>
            <input
              type="text"
              name="name"
              value={formData.name}
              onChange={handleChange}
            className="text-sm w-full px-4 py-2.5 bg-transparent text-google-text border border-google-border rounded-lg focus:ring-2 focus:ring-google-green focus:border-google-green placeholder:text-google-muted"
              placeholder="my-awesome-project"
              required
            />
          </div>

          <div>
            <label className="block text-sm font-normal text-google-muted mb-2">
              Password
            </label>
            <input
              type="password"
              name="password"
              value={formData.password}
              onChange={handleChange}
            className="w-full px-4 py-2.5 bg-transparent text-google-text border border-google-border rounded-lg focus:ring-2 focus:ring-google-green focus:border-google-green placeholder:text-google-muted"
              placeholder="••••••••"
              required
              autoComplete="new-password"
            />
          </div>

          <button
            type="submit"
            disabled={loading}
            className={`w-full py-2.5 rounded-lg text-sm font-medium transition-colors ${
              loading
                ? "bg-google-border text-google-muted cursor-not-allowed"
                : "bg-[#2f7759] text-white hover:bg-[#398465]"
            }`}
          >
            {loading ? "Logging in..." : "Login"}
          </button>
        </form>

        <p className="text-center text-sm text-google-muted mt-6">
          Don't have a project?{" "}
          <Link
            to="/register"
            className="text-google-green hover:text-[#58c28f] font-medium"
          >
            Create one here
          </Link>
        </p>
      </div>
    </div>
  );
}

export default Login;
