"""
Setup for Guardicore Dynatrace Extension
"""

from setuptools import setup, find_packages

setup(
    name="custom_guardicore",
    version="0.0.30",
    description="Dynatrace Extension for Guardicore Aggregator Monitoring",
    author="Yamana",
    packages=find_packages(),
    install_requires=[
        "requests>=2.31.0",
        "dt-extensions-sdk",
    ],
    python_requires=">=3.10",
)
