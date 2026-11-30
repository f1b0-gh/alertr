# Native rule-match alerts published from an accepted Detectr receipt.
{
  format_version = 1,
  dataset = "detectr.matches",
  catalogue_version = "V20261111",
  ecs_version = "9.5.0",
  roles_populated = [],
  selections = [{
    kind = "event",
    id = "sigma_match",
    class = "detection",
    activity = "alert",
    profiles = [{ domain = "response", name = "detection_rule" }],
  }],
}
