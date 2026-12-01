{
    "name": "Integration Framework",
    "version": "18.0.2.0.0",
    "summary": "HTTP and SFTP connectors with auth, retries and logging",
    "author": "Odoo PS",
    "website": "https://www.odoo.com",
    "license": "OEEL-1",
    "depends": ["mail"],
    "external_dependencies": {"python": ["paramiko"]},
    "data": [
        "security/ir.model.access.csv",
        "views/integration_connector_views.xml",
        "views/integration_connector_log_views.xml",
        "views/integration_framework_menus.xml",
    ],
}
