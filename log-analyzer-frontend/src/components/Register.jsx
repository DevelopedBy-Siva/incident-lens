import React, { useState } from "react";
import { useNavigate, Link } from "react-router-dom";
import { authAPI, notifyAuthenticated } from "../services/api";
import { AlertCircle, ArrowRight } from "lucide-react";
import Brand from "./Brand";

function validateField(name, value) {
  if (name === "name") {
    if (value.length < 3 || value.length > 50) {
      return "Project name must be between 3 and 50 characters.";
    }
    if (!/^[A-Za-z0-9_-]+$/.test(value)) {
      return "Use only letters, numbers, hyphens, or underscores.";
    }
  }
  if (name === "password" && value.length < 8) {
    return "Password must be at least 8 characters.";
  }
  return "";
}

function Register() {
  const navigate = useNavigate();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [formData, setFormData] = useState({ name: "", password: "" });
  const [touched, setTouched] = useState({});

  const handleChange = (e) => {
    setFormData((prev) => ({ ...prev, [e.target.name]: e.target.value }));
  };

  const handleBlur = (e) => {
    setTouched((prev) => ({ ...prev, [e.target.name]: true }));
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setTouched({ name: true, password: true });
    if (validateField("name", formData.name) || validateField("password", formData.password)) {
      return;
    }
    setError("");
    setLoading(true);
    try {
      const response = await authAPI.register(formData);
      const { access_token, project } = response.data;
      localStorage.setItem("token", access_token);
      localStorage.setItem("project", JSON.stringify(project));
      notifyAuthenticated();
      navigate("/integrations"); // send straight to Integrations to connect tools
    } catch (err) {
      const detail = err.response?.data?.detail;
      if (typeof detail === "string") {
        setError(detail);
      } else if (detail?.errors) {
        setError(detail.errors.map((e) => e.message).join(", "));
      } else {
        setError("Registration failed. Please try again.");
      }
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
        <div>
          <div className="text-center mb-7">
            <h1 className="text-2xl font-semibold tracking-[-0.025em] text-google-text mb-1">
              Create Project
            </h1>
            <p className="text-sm text-google-muted mt-2">
              Create your incident workspace.
            </p>
          </div>

          {error && (
            <div className="mb-6 p-4 bg-red-950/40 border border-google-red/30 rounded-lg flex items-start">
              <AlertCircle className="text-google-red mr-3 shrink-0" size={18} />
              <p className="text-google-red text-sm">{error}</p>
            </div>
          )}

          <form onSubmit={handleSubmit} noValidate className="space-y-5">
            <div>
              <label htmlFor="project-name" className="mb-2 block text-sm text-google-muted">
                Project Name
              </label>
              <input
                id="project-name"
                type="text"
                name="name"
                value={formData.name}
                onChange={handleChange}
                className={`w-full px-4 py-2.5 bg-transparent text-google-text border rounded-lg focus:ring-2 focus:ring-google-green focus:border-google-green placeholder:text-google-muted text-sm ${touched.name && validateField("name", formData.name) ? "border-google-red" : "border-google-border"}`}
                placeholder="my-project"
                required
                minLength={3}
                maxLength={50}
                pattern="[-A-Za-z0-9_]+"
                aria-invalid={Boolean(touched.name && validateField("name", formData.name))}
                aria-describedby={touched.name && validateField("name", formData.name) ? "project-name-error" : undefined}
                onBlur={handleBlur}
              />
              {touched.name && validateField("name", formData.name) && (
                <p id="project-name-error" className="mt-1.5 text-xs text-google-red" role="alert">
                  {validateField("name", formData.name)}
                </p>
              )}
            </div>

            <div>
              <label htmlFor="project-password" className="mb-2 block text-sm text-google-muted">
                Password
              </label>
              <input
                id="project-password"
                type="password"
                name="password"
                value={formData.password}
                onChange={handleChange}
                className={`w-full px-4 py-2.5 bg-transparent text-google-text border rounded-lg focus:ring-2 focus:ring-google-green focus:border-google-green placeholder:text-google-muted text-sm ${touched.password && validateField("password", formData.password) ? "border-google-red" : "border-google-border"}`}
                placeholder="••••••••"
                required
                minLength={8}
                autoComplete="new-password"
                aria-invalid={Boolean(touched.password && validateField("password", formData.password))}
                aria-describedby={touched.password && validateField("password", formData.password) ? "project-password-error" : undefined}
                onBlur={handleBlur}
              />
              {touched.password && validateField("password", formData.password) && (
                <p id="project-password-error" className="mt-1.5 text-xs text-google-red" role="alert">
                  {validateField("password", formData.password)}
                </p>
              )}
            </div>

            <button
              type="submit"
              disabled={loading || !formData.name || !formData.password}
              className="w-full py-2.5 rounded-lg text-sm font-medium text-white transition-colors flex items-center justify-center gap-2 bg-[#2f7759] hover:bg-[#398465] disabled:bg-google-border disabled:text-google-muted disabled:cursor-not-allowed"
            >
              {loading ? (
                "Creating..."
              ) : (
                <>
                  <span>Create Project</span>
                  <ArrowRight size={16} />
                </>
              )}
            </button>
          </form>

          <p className="text-center text-sm text-google-muted mt-6">
            Already have a project?{" "}
            <Link
              to="/login"
              className="text-google-green hover:text-[#58c28f] font-medium"
            >
              Login here
            </Link>
          </p>
        </div>
      </div>
    </div>
  );
}

export default Register;
