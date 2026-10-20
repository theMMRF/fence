"""Exercise the real gen3users checks without initializing Fence's database."""

import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

from gen3users import validation as stock
import yaml

spec = importlib.util.spec_from_file_location(
    "visibility_usersync_validation",
    Path(__file__).resolve().parents[2] / "fence/sync/validation.py",
)
validation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(validation)


def document(service="indexd", method="read-metadata"):
    return {
        "users": {},
        "authz": {
            "roles": [
                {
                    "id": "viewer",
                    "permissions": [
                        {"id": "view", "action": {"service": service, "method": method}}
                    ],
                }
            ],
        },
    }


class UserYAMLValidationTests(unittest.TestCase):
    def test_stock_rejects_new_action_but_runtime_wrapper_accepts_it(self):
        contents = yaml.safe_dump(document())
        with self.assertRaises(AssertionError):
            stock.validate_user_yaml(contents)
        validation.validate_user_yaml(contents)

    def test_original_metadata_action_is_not_changed(self):
        contents = yaml.safe_dump(document())
        method = stock.validate_method
        validation.validate_user_yaml(contents)
        self.assertEqual(yaml.safe_load(contents), document())
        self.assertIs(stock.validate_method, method)
        with patch.object(validation, "stock_validate_user_yaml") as validate:
            validation.validate_user_yaml(contents)
        checked = yaml.safe_load(validate.call_args.args[0])
        self.assertEqual(
            checked["authz"]["roles"][0]["permissions"][0]["action"],
            {"service": "indexd", "method": "read"},
        )

    def test_wrong_service_and_unknown_methods_still_fail(self):
        for service, method in (
            ("fence", "read-metadata"),
            ("*", "read-metadata"),
            ("indexd", "read_metadata"),
        ):
            with self.subTest(service=service, method=method), self.assertRaises(
                AssertionError
            ):
                validation.validate_user_yaml(yaml.safe_dump(document(service, method)))

    def test_unrelated_bad_role_is_not_hidden_by_metadata_role(self):
        data = document()
        other = document("fence", "read_storage")["authz"]["roles"][0]
        other["id"] = "other"
        data["authz"]["roles"].append(other)
        with self.assertRaises(AssertionError):
            validation.validate_user_yaml(yaml.safe_dump(data))

    def test_invalid_policy_reference_still_fails(self):
        data = document()
        data["authz"]["policies"] = [
            {"id": "broken", "role_ids": ["missing"], "resource_paths": ["/missing"]}
        ]
        with self.assertRaises(AssertionError):
            validation.validate_user_yaml(yaml.safe_dump(data))

    def test_broad_public_role_still_fails(self):
        data = document()
        data["authz"].update(
            {
                "resources": [{"name": "open"}],
                "roles": data["authz"]["roles"]
                + [
                    {
                        "id": "broad",
                        "permissions": [
                            {
                                "id": "broad-read",
                                "action": {"service": "*", "method": "read"},
                            }
                        ],
                    }
                ],
                "policies": [
                    {"id": "public", "role_ids": ["broad"], "resource_paths": ["/open"]}
                ],
                "anonymous_policies": ["public"],
            }
        )
        with self.assertRaises(AssertionError):
            validation.validate_user_yaml(yaml.safe_dump(data))

    def test_legacy_role_section_accepts_metadata_action(self):
        data = document()
        data["rbac"] = data.pop("authz")
        validation.validate_user_yaml(yaml.safe_dump(data))

    def test_metadata_action_is_not_accepted_as_legacy_user_privilege(self):
        data = document()
        data["authz"]["resources"] = [
            {
                "name": "programs",
                "subresources": [
                    {
                        "name": "MMRF",
                        "subresources": [
                            {"name": "projects", "subresources": [{"name": "one"}]}
                        ],
                    }
                ],
            }
        ]
        data["users"] = {
            "test@example.org": {
                "projects": [{"auth_id": "one", "privilege": ["read-metadata"]}]
            }
        }
        with self.assertRaises(AssertionError):
            validation.validate_user_yaml(yaml.safe_dump(data))

    def test_alias_outside_roles_is_not_modified(self):
        data = document()
        action = data["authz"]["roles"][0]["permissions"][0]["action"]
        data["example_action"] = action
        with patch.object(validation, "stock_validate_user_yaml") as validate:
            validation.validate_user_yaml(yaml.safe_dump(data))
        checked = yaml.safe_load(validate.call_args.args[0])
        self.assertEqual(checked["example_action"]["method"], "read-metadata")

    def test_ordinary_methods_use_original_stock_validation(self):
        contents = yaml.safe_dump(document("fence", "read-storage"))
        with patch.object(validation, "stock_validate_user_yaml") as validate:
            validation.validate_user_yaml(contents)
        validate.assert_called_once_with(contents, "user.yaml")


if __name__ == "__main__":
    unittest.main()
