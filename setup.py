from setuptools import setup, find_packages
with open("README.md", encoding="utf-8") as f:
    long_description = f.read()
setup(
    name="securedash",
    version="1.0.0",
    description="Defensive security monitoring dashboard — port scan, SSL, log analysis, CVE tracking",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/OrbitScript/securedash",
    packages=find_packages(),
    python_requires=">=3.8",
    install_requires=[],
    entry_points={"console_scripts": ["securedash=securedash.dashboard:run"]},
)
