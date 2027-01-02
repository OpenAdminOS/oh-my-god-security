resource "azurerm_role_assignment" "reader" {
  scope                = var.single_resource_id
  role_definition_name = "Reader"
  principal_id         = var.reader_id
}
resource "azuread_app_role_assignment" "graph" {
  app_role_id         = var.user_read_all
  principal_object_id = var.reader_id
  resource_object_id  = var.graph_id
}
