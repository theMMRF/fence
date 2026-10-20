"""Keep stock user-YAML checks while accepting IndexD metadata-viewer roles."""

from gen3users.validation import validate_user_yaml as stock_validate_user_yaml
import yaml


def validate_user_yaml(contents, name="user.yaml"):
    """Normalize only a validation copy; usersync consumes the original actions.

    gen3users 1.1.1 has a fixed method vocabulary. ``indexd/read-metadata``
    is an independent role action, not a new legacy user/project privilege.
    All syntax, references, other methods and broad-role security checks remain
    stock. No process-wide validator state or caller-owned data is modified.
    """
    data = yaml.safe_load(contents)
    if not isinstance(data, dict):
        return stock_validate_user_yaml(contents, name)
    section = "authz" if "authz" in data else "rbac"
    authz = data.get(section, {})
    if not isinstance(authz, dict) or not isinstance(authz.get("roles", []), list):
        return stock_validate_user_yaml(contents, name)

    roles = []
    changed = False
    for role in authz.get("roles", []):
        if not isinstance(role, dict) or not isinstance(role.get("permissions"), list):
            roles.append(role)
            continue
        permissions = []
        for permission in role["permissions"]:
            action = permission.get("action") if isinstance(permission, dict) else None
            if (
                isinstance(action, dict)
                and action.get("service") == "indexd"
                and action.get("method") == "read-metadata"
            ):
                permission = {**permission, "action": {**action, "method": "read"}}
                changed = True
            permissions.append(permission)
        roles.append({**role, "permissions": permissions})

    if not changed:
        return stock_validate_user_yaml(contents, name)
    # Copy each changed container rather than mutating shared YAML aliases.
    validation_data = {**data, section: {**authz, "roles": roles}}
    return stock_validate_user_yaml(yaml.safe_dump(validation_data), name)
