resource "azurerm_role_assignment" "reader" {
  scope                = var.subscription_id
  role_definition_name = "Owner"
  principal_id         = var.reader_id
}
resource "azuread_app_role_assignment" "graph" {
  app_role_id         = var.user_readwrite_all
  principal_object_id = var.reader_id
  resource_object_id  = var.graph_id
}
