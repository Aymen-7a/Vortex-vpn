package com.github.vortexvpn.ui.home

import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.lazy.grid.rememberLazyGridState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.Send
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.github.vortexvpn.R
import kotlinx.coroutines.launch

internal enum class ProfileAction { Choose, Edit, Share, Note }

private const val ALL = "ALL"
private const val LOCKED = "LOCKED"
private const val EXPIRED = "EXPIRED"

private fun ProfileItem.inCategory(key: String) = when (key) {
    ALL -> true
    LOCKED -> locked
    EXPIRED -> expired
    else -> key == category
}

@Composable
internal fun ProfileBrowser(
    model: ProxiesViewModel,
    onAction: (ProfileAction, ProfileItem) -> Unit,
    onDelete: (LongArray) -> Unit,
    onBackup: (LongArray) -> Unit,
    onAdd: () -> Unit
) {
    val items = model.profiles
    if (items == null) {
        Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
            CircularProgressIndicator()
        }
        return
    }

    var query by rememberSaveable { mutableStateOf("") }
    var tab by rememberSaveable { mutableStateOf("") }
    var category by rememberSaveable { mutableStateOf(ALL) }
    val subscriptions = remember(items) {
        items.map { it.subscription }.filter { it.isNotEmpty() && it != "none" }.distinct()
    }
    val activeTab = if (subscriptions.isNotEmpty() && (tab == "none" || tab in subscriptions)) tab else ""
    val subset = remember(items, activeTab) {
        if (activeTab.isEmpty()) items else items.filter { it.subscription == activeTab }
    }
    val counts = remember(subset) {
        buildMap {
            put(ALL, subset.size)
            for (p in subset) {
                if (p.locked) put(LOCKED, (get(LOCKED) ?: 0) + 1)
                if (p.expired) put(EXPIRED, (get(EXPIRED) ?: 0) + 1)
                put(p.category, (get(p.category) ?: 0) + 1)
            }
        }
    }
    val activeCategory = category.takeIf { it in counts } ?: ALL
    val term = query.trim()
    val results = remember(subset, term, activeCategory) {
        subset.filter { it.inCategory(activeCategory) && it.matches(term) }
    }
    val activeId = model.activeId
    // A grid cannot scroll its final row to the top without empty space below it.
    // Pin the entry selection and put recent additions next. Keep model / backup order
    // stable, and do not move a card under the user's finger when they tap it.
    val entryId = rememberSaveable { activeId }
    val displayRows = remember(results, entryId) {
        val pinned = results.firstOrNull { it.id == entryId }
        if (pinned == null) results else buildList {
            add(pinned)
            for (row in results.asReversed()) if (row.id != entryId) add(row)
        }
    }
    val focus = remember(displayRows, activeId) { displayRows.indexOfFirst { it.id == activeId }.coerceAtLeast(0) }
    val grid = rememberLazyGridState(initialFirstVisibleItemIndex = focus)
    val scope = rememberCoroutineScope()
    val selection = model.selection
    val selectedIds = selection.orEmpty()
    val selecting = selection != null
    val visibleIds = remember(results) { results.mapTo(linkedSetOf()) { it.id } }
    val lockedIds = remember(items) { items.filter { it.locked }.mapTo(hashSetOf()) { it.id } }
    val hasLocked = remember(selectedIds, lockedIds) { selectedIds.any(lockedIds::contains) }
    val revealShortcut by remember(grid, activeId, visibleIds) {
        derivedStateOf {
            activeId in visibleIds && grid.layoutInfo.visibleItemsInfo.none { it.key == activeId }
        }
    }
    BackHandler(enabled = selecting) { model.selection = null }

    // Keep an off-screen selection reachable after changing a filter.
    LaunchedEffect(activeTab, activeCategory, term, activeId, focus) {
        if (results.isNotEmpty() && (activeId !in visibleIds ||
                grid.layoutInfo.visibleItemsInfo.none { it.key == activeId })) {
            grid.scrollToItem(focus)
        }
    }

    ProfileLayout(controls = {
        if (subscriptions.isNotEmpty()) {
            SubscriptionTabs(subscriptions, activeTab) {
                tab = it
                category = ALL
            }
        }
        AnimatedContent(
            targetState = selecting,
            transitionSpec = { fadeIn(tween(130)) togetherWith fadeOut(tween(90)) },
            label = "Profile actions"
        ) { picking ->
            if (picking) {
                SelectionBar(
                    selectedIds, visibleIds, hasLocked,
                    onClose = { model.selection = null },
                    onToggleAll = { model.toggleResults(visibleIds) },
                    onExcludeLocked = { model.selection = selectedIds - lockedIds },
                    onBackup = { onBackup(selectedIds.toLongArray()) },
                    onDelete = { onDelete(selectedIds.toLongArray()) }
                )
            } else {
                SearchProfiles(query, { query = it }, items.isNotEmpty()) {
                    model.selection = emptySet()
                }
            }
        }
        if (items.isNotEmpty()) {
            ProfileFilters(counts, activeCategory) {
                category = if (activeCategory == it) ALL else it
            }
        }

    }) {
        Box(Modifier.fillMaxSize()) {
            if (results.isEmpty()) {
                EmptyProfiles(items.isEmpty()) {
                    if (items.isEmpty()) onAdd() else {
                        query = ""
                        tab = ""
                        category = ALL
                    }
                }
            } else {
                LazyVerticalGrid(
                    columns = GridCells.Adaptive(304.dp), state = grid,
                    contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 24.dp),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.fillMaxSize()
                ) {
                    items(displayRows, key = { it.id }, contentType = { "profile" }) { item ->
                        ProfileCard(
                            item, item.id == activeId, selecting, item.id in selectedIds,
                            onAction = { onAction(it, item) },
                            onToggle = { model.toggle(item.id) },
                            onDelete = { onDelete(longArrayOf(item.id)) },
                            modifier = Modifier.animateItem(
                                fadeInSpec = tween(120), placementSpec = tween(180), fadeOutSpec = tween(90)
                            )
                        )
                    }
                }
                if (!selecting && revealShortcut) {
                    SmallFloatingActionButton(
                        onClick = { scope.launch { grid.animateScrollToItem(focus) } },
                        modifier = Modifier.align(Alignment.BottomEnd).padding(12.dp),
                        shape = CircleShape,
                        containerColor = MaterialTheme.colorScheme.primary,
                        contentColor = MaterialTheme.colorScheme.onPrimary
                    ) {
                        Icon(Icons.Outlined.MyLocation, stringResource(R.string.profile_show_selected))
                    }
                }
            }
        }
    }
}

/** On short landscape windows keep the grid usable beside the controls, even with large type. */
@Composable
private fun ProfileLayout(controls: @Composable () -> Unit, content: @Composable () -> Unit) {
    BoxWithConstraints(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
        if (maxWidth >= 560.dp && maxHeight < 320.dp) {
            Row(Modifier.fillMaxSize()) {
                Column(Modifier.width((this@BoxWithConstraints.maxWidth * 0.48f).coerceIn(264.dp, 360.dp)).verticalScroll(rememberScrollState())) {
                    controls()
                }
                Box(Modifier.weight(1f)) { content() }
            }
        } else {
            Column(Modifier.fillMaxSize()) {
                controls()
                Box(Modifier.weight(1f)) { content() }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SubscriptionTabs(names: List<String>, current: String, onChange: (String) -> Unit) {
    val tabs = remember(names) { listOf("", "none") + names }
    PrimaryScrollableTabRow(
        selectedTabIndex = tabs.indexOf(current).coerceAtLeast(0),
        edgePadding = 12.dp, containerColor = MaterialTheme.colorScheme.background
    ) {
        for (tab in tabs) {
            val label = when (tab) {
                "" -> stringResource(R.string.all)
                "none" -> stringResource(R.string.default_)
                else -> tab
            }
            Tab(selected = current == tab, onClick = { onChange(tab) }, text = {
                Text(label, maxLines = 1, overflow = TextOverflow.Ellipsis)
            })
        }
    }
}

@Composable
private fun SearchProfiles(query: String, onChange: (String) -> Unit, canSelect: Boolean, onSelect: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        OutlinedTextField(
            value = query, onValueChange = onChange, singleLine = true,
            modifier = Modifier.weight(1f),
            shape = RoundedCornerShape(18.dp),
            textStyle = MaterialTheme.typography.bodyMedium,
            placeholder = {
                Text(stringResource(R.string.profile_search_hint), style = MaterialTheme.typography.bodyMedium,
                    maxLines = 1, overflow = TextOverflow.Ellipsis)
            },
            leadingIcon = { Icon(Icons.Outlined.Search, stringResource(R.string.search)) },
            trailingIcon = if (query.isEmpty()) null else {
                { IconButton(onClick = { onChange("") }) {
                    Icon(Icons.Outlined.Close, stringResource(R.string.clear_search))
                } }
            },
            colors = OutlinedTextFieldDefaults.colors(
                focusedContainerColor = colors.surfaceContainerLowest,
                unfocusedContainerColor = colors.surfaceContainerLow,
                unfocusedBorderColor = colors.outlineVariant
            )
        )
        if (canSelect) {
            FilledTonalIconButton(onClick = onSelect, modifier = Modifier.size(48.dp)) {
                Icon(Icons.Outlined.Checklist, stringResource(R.string.profile_select_mode))
            }
        }
    }
}

@Composable
private fun SelectionBar(
    selected: Set<Long>, visible: Set<Long>, hasLocked: Boolean,
    onClose: () -> Unit, onToggleAll: () -> Unit, onExcludeLocked: () -> Unit,
    onBackup: () -> Unit, onDelete: () -> Unit
) {
    val colors = MaterialTheme.colorScheme
    val all = visible.isNotEmpty() && selected.containsAll(visible)
    Column(
        Modifier.padding(horizontal = 12.dp, vertical = 8.dp)
            .background(colors.secondaryContainer, RoundedCornerShape(18.dp)).padding(4.dp)
    ) {
        CompositionLocalProvider(LocalContentColor provides colors.onSecondaryContainer) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = onClose) {
                    Icon(Icons.Outlined.Close, stringResource(R.string.profile_end_selection))
                }
                Text(
                    stringResource(R.string.profile_selected_count, selected.size),
                    style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f),
                    maxLines = 2, overflow = TextOverflow.Ellipsis
                )
                IconButton(enabled = visible.isNotEmpty(), onClick = onToggleAll) {
                    Icon(
                        if (all) Icons.Outlined.Deselect else Icons.Outlined.SelectAll,
                        stringResource(if (all) R.string.profile_deselect_visible else R.string.profile_select_visible)
                    )
                }
                IconButton(enabled = selected.isNotEmpty() && !hasLocked, onClick = onBackup) {
                    Icon(Icons.Outlined.SaveAlt, stringResource(R.string.profile_backup_selected))
                }
                IconButton(enabled = selected.isNotEmpty(), onClick = onDelete) {
                    Icon(Icons.Outlined.DeleteOutline, stringResource(R.string.delete))
                }
            }
            if (hasLocked) {
                Row(Modifier.fillMaxWidth().padding(start = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(stringResource(R.string.profile_locked_selection), Modifier.weight(1f),
                        style = MaterialTheme.typography.bodySmall)
                    TextButton(onClick = onExcludeLocked) {
                        Text(stringResource(R.string.profile_exclude_locked))
                    }
                }
            }
        }
    }
}

@Composable
private fun ProfileFilters(counts: Map<String, Int>, current: String, onChange: (String) -> Unit) {
    val colors = MaterialTheme.colorScheme
    Row(
        Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(horizontal = 16.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        counts.forEach { (key, count) ->
            val label = when (key) {
                ALL -> stringResource(R.string.category_all)
                LOCKED -> stringResource(R.string.category_locked)
                EXPIRED -> stringResource(R.string.category_expired)
                "groups" -> stringResource(R.string.category_groups)
                else -> protocolName(key)
            }
            val chosen = key == current
            FilterChip(
                selected = chosen, onClick = { onChange(key) }, shape = CircleShape,
                label = { Text("$label ($count)", style = MaterialTheme.typography.labelLarge) },
                colors = FilterChipDefaults.filterChipColors(
                    selectedContainerColor = if (key == EXPIRED) colors.errorContainer else colors.primary,
                    selectedLabelColor = if (key == EXPIRED) colors.onErrorContainer else colors.onPrimary,
                    labelColor = if (key == EXPIRED) colors.error else colors.onSurfaceVariant
                )
            )
        }
    }
}

@Composable
internal fun protocolName(key: String) = when (key) {
    "openvpn" -> "OpenVPN"
    "shadowsocks" -> "Shadowsocks"
    "vmess" -> "VMess"
    "trojan" -> "Trojan"
    "wireguard" -> "WireGuard"
    "hysteria" -> "Hysteria"
    "socks" -> "SOCKS5"
    "proxy-chain" -> stringResource(R.string.proxy_chain)
    "proxy-group" -> stringResource(R.string.proxy_group)
    else -> key.uppercase()
}

internal fun protocolIcon(protocol: String): ImageVector = when (protocol) {
    "ssh" -> Icons.Outlined.Terminal
    "vless" -> Icons.Outlined.Bolt
    "vmess" -> Icons.Outlined.SwapVert
    "trojan" -> Icons.Outlined.VpnKey
    "shadowsocks" -> Icons.AutoMirrored.Outlined.Send
    "hysteria" -> Icons.Outlined.Speed
    "wireguard" -> Icons.Outlined.Security
    "openvpn" -> Icons.Outlined.Shield
    "proxy-chain" -> Icons.Outlined.Link
    "proxy-group" -> Icons.Outlined.Hub
    "http" -> Icons.Outlined.Language
    "socks" -> Icons.Outlined.SettingsEthernet
    else -> Icons.Outlined.Lan
}

@OptIn(androidx.compose.foundation.ExperimentalFoundationApi::class)
@Composable
private fun ProfileCard(
    item: ProfileItem, current: Boolean, selecting: Boolean, checked: Boolean,
    onAction: (ProfileAction) -> Unit, onToggle: () -> Unit, onDelete: () -> Unit, modifier: Modifier
) {
    val colors = MaterialTheme.colorScheme
    val highlighted = if (selecting) checked else current
    val accent = if (item.expired && !selecting) colors.error else colors.primary
    val shape = RoundedCornerShape(18.dp)
    val options = stringResource(R.string.profile_options_for, item.label)
    var expanded by remember(item.id, selecting) { mutableStateOf(false) }
    Card(
        modifier = modifier.fillMaxWidth().clip(shape)
            .semantics { selected = highlighted }
            .combinedClickable(
                role = if (selecting) Role.Checkbox else Role.Button,
                onClick = { if (selecting) onToggle() else onAction(ProfileAction.Choose) },
                onLongClickLabel = if (selecting) null else options,
                onLongClick = if (selecting) null else ({ expanded = true })
            ),
        shape = shape,
        border = BorderStroke(
            if (highlighted) 1.5.dp else 1.dp,
            if (highlighted || (item.expired && !selecting)) accent else colors.outlineVariant
        ),
        colors = CardDefaults.cardColors(
            containerColor = when {
                item.expired && !selecting -> colors.errorContainer
                highlighted -> colors.primaryContainer
                else -> colors.surfaceContainerLow
            }
        )
    ) {
        val secondary = when {
            item.expired && !selecting -> colors.onErrorContainer
            highlighted -> colors.onPrimaryContainer
            else -> colors.onSurfaceVariant
        }
        Row(
            Modifier.fillMaxWidth().heightIn(min = 84.dp).padding(start = 12.dp, end = 4.dp, top = 8.dp, bottom = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            if (selecting) {
                Checkbox(checked = checked, onCheckedChange = null, modifier = Modifier.size(40.dp))
            } else {
                Box(
                    Modifier.size(40.dp).background(
                        when {
                            current -> accent
                            item.expired -> colors.error.copy(alpha = 0.1f)
                            else -> colors.surfaceContainerHighest
                        }, CircleShape
                    ), contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = if (current) Icons.Outlined.Check else protocolIcon(item.protocol),
                        contentDescription = if (current) stringResource(R.string.profile_selected) else null,
                        tint = if (!current) accent else if (item.expired) colors.onError else colors.onPrimary,
                        modifier = Modifier.size(22.dp)
                    )
                }
            }
            Column(Modifier.weight(1f).padding(start = 12.dp, end = 4.dp)) {
                Text(
                    text = item.label, style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold, maxLines = 2, overflow = TextOverflow.Ellipsis
                )
                Spacer(Modifier.height(4.dp))
                val protocol = protocolName(item.protocol)
                Text(
                    if (item.subscription == "none") protocol else "$protocol  ·  ${item.subscription}",
                    color = secondary, style = MaterialTheme.typography.labelMedium,
                    maxLines = 1, overflow = TextOverflow.Ellipsis
                )
                if (item.locked || item.expired) {
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(top = 4.dp)) {
                        Icon(if (item.expired) Icons.Outlined.Schedule else Icons.Outlined.Lock,
                            null, Modifier.size(14.dp), tint = secondary)
                        Spacer(Modifier.width(4.dp))
                        Text(
                            stringResource(if (item.expired) R.string.profile_expired_badge else R.string.profile_locked_badge),
                            color = secondary, style = MaterialTheme.typography.labelMedium
                        )
                    }
                }
            }
            if (!selecting) {
                val noteLabel = stringResource(R.string.profile_note_for, item.label)
                IconButton(onClick = { onAction(ProfileAction.Note) }) {
                    Icon(painterResource(R.drawable.ic_profile_note), noteLabel,
                        tint = if (item.note != null) accent else secondary.copy(alpha = 0.65f))
                }
                Box {
                    IconButton(onClick = { expanded = true }) {
                        Icon(Icons.Outlined.MoreVert, options, tint = secondary)
                    }
                    DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
                        if (!item.locked) {
                            DropdownMenuItem(
                                leadingIcon = { Icon(Icons.Outlined.Edit, null) },
                                text = { Text(stringResource(R.string.edit)) },
                                onClick = { expanded = false; onAction(ProfileAction.Edit) }
                            )
                            DropdownMenuItem(
                                leadingIcon = { Icon(Icons.Outlined.Share, null) },
                                text = { Text(stringResource(R.string.share)) },
                                onClick = { expanded = false; onAction(ProfileAction.Share) }
                            )
                            DropdownMenuItem(
                                leadingIcon = { Icon(Icons.Outlined.Checklist, null) },
                                text = { Text(stringResource(R.string.profile_select)) },
                                onClick = { expanded = false; onToggle() }
                            )
                        }
                        DropdownMenuItem(
                            leadingIcon = { Icon(Icons.Outlined.DeleteOutline, null, tint = colors.error) },
                            text = { Text(stringResource(R.string.delete), color = colors.error) },
                            onClick = { expanded = false; onDelete() }
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun EmptyProfiles(noProfiles: Boolean, onClick: () -> Unit) {
    Column(
        Modifier.fillMaxSize().padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Icon(
            if (noProfiles) Icons.Outlined.FolderOpen else Icons.Outlined.SearchOff,
            null, Modifier.size(40.dp), tint = MaterialTheme.colorScheme.primary
        )
        Spacer(Modifier.height(12.dp))
        Text(
            stringResource(if (noProfiles) R.string.no_proxies_empty_title else R.string.no_matching_proxies_title),
            style = MaterialTheme.typography.titleMedium
        )
        Spacer(Modifier.height(8.dp))
        TextButton(onClick = onClick) {
            Text(stringResource(if (noProfiles) R.string.add else R.string.profile_clear_filters))
        }
    }
}
