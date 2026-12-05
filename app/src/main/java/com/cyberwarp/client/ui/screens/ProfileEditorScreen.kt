@Composable
fun ProfileEditorScreen(onBack: () -> Unit, vm: ProfileEditorViewModel = viewModel()) {
    val s by vm.state.collectAsStateWithLifecycle()

    LaunchedEffect(s.done) { if (s.done) onBack() }

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).imePadding().padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, "Back") }
            Text(if (s.isNew) "New profile" else "Edit profile", style = MaterialTheme.typography.headlineSmall)
        }

        if (s.loading) {
            CircularProgressIndicator()
            return@Column
        }

        CyberCard {
            Text("Profile", style = MaterialTheme.typography.titleMedium)
            CyberTextField(s.name, { v -> vm.edit { it.copy(name = v) } }, "Name", isError = s.name.isBlank())
            CyberTextField(s.region, { v -> vm.edit { it.copy(region = v) } }, "Region")
            CyberTextField(s.scene, { v -> vm.edit { it.copy(scene = v) } }, "Scene")
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Protocol.entries.forEach { p ->
                    FilterChip(
                        selected = s.protocol == p,
                        onClick = { vm.edit { it.copy(protocol = p) } },
                        label = { Text(p.label) }
                    )
                }
            }
            if (s.protocol == Protocol.MASQUE) {
                Text(
                    "MASQUE runs through a native engine library (libusque_bridge.so). " +
                        "Without it, connecting with Device Traffic on reports an error; WireGuard works out of the box.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error
                )
            }
        }

        WarpConfigSection(
            s = s,
            onRegister = vm::register,
            onPrivateKey = vm::setPrivateKey,
            onEdit = vm::edit,
            onRegenerate = vm::regenerate,
            onImport = vm::importWgQuick,
            onInfo = vm::info
        )

        s.error?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
        s.info?.let { Text(it, color = MaterialTheme.colorScheme.secondary, style = MaterialTheme.typography.bodySmall) }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = vm::save, enabled = s.reg !is RegStatus.Working) { Text("Save") }
            OutlinedButton(onClick = onBack) { Text("Cancel") }
        }
        Text(
            "Changes apply the next time you connect.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(Modifier.height(8.dp))
    }
}
