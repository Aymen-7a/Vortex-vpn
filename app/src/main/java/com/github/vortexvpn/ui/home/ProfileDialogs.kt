package com.github.vortexvpn.ui.home

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.GridItemSpan
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ContentPaste
import androidx.compose.material.icons.outlined.FolderOpen
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.github.vortexvpn.R
import com.github.vortexvpn.database.Proxy
import com.github.vortexvpn.ui.SafeRichText
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun AddProfilesSheet(
    protocols: List<String>,
    onDismiss: () -> Unit,
    onPaste: () -> Unit,
    onFile: () -> Unit,
    onScan: () -> Unit,
    onCreate: (String, String) -> Unit
) {
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = MaterialTheme.colorScheme.surface
    ) {
        LazyVerticalGrid(
            columns = GridCells.Adaptive(100.dp),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 20.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            item(key = "import", contentType = "actions", span = { GridItemSpan(maxLineSpan) }) {
                Column {
                    Text(stringResource(R.string.profile_add), style = MaterialTheme.typography.titleLarge)
                    Spacer(Modifier.height(16.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        AddTile(Icons.Outlined.ContentPaste, stringResource(R.string.profile_paste), Modifier.weight(1f),
                            primary = true) { onDismiss(); onPaste() }
                        AddTile(Icons.Outlined.FolderOpen, stringResource(R.string.profile_file), Modifier.weight(1f),
                            primary = true) { onDismiss(); onFile() }
                        AddTile(Icons.Outlined.QrCodeScanner, stringResource(R.string.import_from_qrcode), Modifier.weight(1f),
                            primary = true) { onDismiss(); onScan() }
                    }
                    Text(
                        stringResource(R.string.add_manual_config), modifier = Modifier.padding(vertical = 12.dp),
                        style = MaterialTheme.typography.titleMedium
                    )
                }
            }
            items(protocols, key = { it }, contentType = { "protocol" }) { protocol ->
                val title = protocolName(protocol)
                AddTile(protocolIcon(protocol), title, Modifier.fillMaxWidth()) {
                    onDismiss()
                    onCreate(protocol, title)
                }
            }
        }
    }
}

@Composable
private fun AddTile(icon: ImageVector, title: String, modifier: Modifier, primary: Boolean = false, onClick: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    Surface(
        modifier = modifier,
        color = if (primary) colors.primaryContainer else colors.surfaceContainerLow,
        shape = RoundedCornerShape(18.dp)
    ) {
        Column(
            modifier = Modifier.clickable(role = Role.Button, onClick = onClick)
                .heightIn(min = 88.dp).padding(horizontal = 4.dp, vertical = 12.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            Icon(icon, null, tint = if (primary) colors.onPrimaryContainer else colors.primary)
            Spacer(Modifier.height(8.dp))
            Text(title, style = MaterialTheme.typography.labelLarge, maxLines = 2,
                textAlign = TextAlign.Center, overflow = TextOverflow.Ellipsis)
        }
    }
}

/** Metadata-only editor for raw JSON profiles with no protocol-specific form. */
@Composable
internal fun ProfileDetailsDialog(
    item: ProfileItem, onDismiss: () -> Unit, onSave: suspend (String, String) -> Boolean
) {
    var label by rememberSaveable(item.id) { mutableStateOf(item.label) }
    var note by rememberSaveable(item.id) { mutableStateOf(item.note.orEmpty()) }
    var conflict by remember { mutableStateOf(false) }
    var saving by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    AlertDialog(
        onDismissRequest = { if (!saving) onDismiss() },
        title = { Text(stringResource(R.string.edit)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedTextField(label, { label = it; conflict = false }, singleLine = true,
                    modifier = Modifier.fillMaxWidth(), enabled = !saving,
                    isError = conflict, label = { Text(stringResource(R.string.label)) })
                if (conflict) Text(stringResource(R.string.conflict_label), color = MaterialTheme.colorScheme.error)
                OutlinedTextField(
                    value = note, onValueChange = { note = it }, minLines = 3, maxLines = 7,
                    modifier = Modifier.fillMaxWidth(), enabled = !saving,
                    label = { Text(stringResource(R.string.profile_html_note)) },
                    supportingText = { Text("${note.length} / ${Proxy.MAX_NOTE_LENGTH}") },
                    isError = note.length > Proxy.MAX_NOTE_LENGTH
                )
                TextButton(
                    enabled = note.isNotBlank() && note.length <= Proxy.MAX_NOTE_LENGTH,
                    onClick = { SafeRichText.show(context, label, note) }
                ) { Text(stringResource(R.string.profile_note_preview)) }
            }
        },
        confirmButton = {
            Button(
                enabled = !saving && label.isNotBlank() && note.length <= Proxy.MAX_NOTE_LENGTH,
                onClick = {
                    saving = true
                    scope.launch {
                        if (onSave(label.trim(), note)) onDismiss() else conflict = true
                        saving = false
                    }
                }
            ) { Text(stringResource(R.string.save)) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !saving) { Text(stringResource(R.string.cancel)) }
        }
    )
}
