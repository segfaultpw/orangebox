These are payloads of the recorder's OpenCode plugin
(`internal/harness/opencode_plugin.js`), which builds them from the plugin
hooks and events of OpenCode.

Fifteen are captures: `prompt`, `before_shell`, `after_shell`,
`before_write`, `after_write`, `before_edit`, `before_read`, `before_glob`,
`before_webfetch`, `after_webfetch_error`, `before_execute`,
`before_subagent`, `session_created_child`, `before_shell_child` and
`execution_succeeded`. They were taken from OpenCode 2.5.1 running in a
container without a network, with the plugin installed by
`orangebox harness install opencode` and a stand-in model that answered with
one tool call after another; the working directory was renamed afterwards.

The others are written by hand in the same shape, for the cases the
detection tests need.
