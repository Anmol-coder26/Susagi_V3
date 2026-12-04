package com.susagi.correlation

import java.util.UUID

enum class ThreatNodeType {
    MESSAGE,
    URL,
    DOMAIN,
    QR_PAYLOAD,
    PAYMENT_IDENTIFIER,
    CALL_SESSION,
    REQUESTED_ACTION,
    INCIDENT,
    PROTECTIVE_ACTION
}

enum class ThreatEdgeType {
    CONTAINS_URL,
    REFERENCES_ENTITY,
    REQUESTS_PAYMENT,
    MATCHES_DESTINATION,
    REPEATS_REQUEST,
    CORROBORATES_EVIDENCE,
    RELATED_TO_INCIDENT
}

data class ThreatGraphNode(
    val nodeId: String,
    val type: ThreatNodeType,
    val canonicalValue: String,
    val createdAtMs: Long
)

data class ThreatGraphEdge(
    val edgeId: String = UUID.randomUUID().toString(),
    val fromNodeId: String,
    val toNodeId: String,
    val relation: ThreatEdgeType,
    val confidence: Double,
    val rationale: String,
    val uncertainty: String = "Structural correlation only; attribution outside the device is unverified."
)

data class CoordinatedClusterSummary(
    val incidentId: String,
    val nodes: List<ThreatGraphNode>,
    val edges: List<ThreatGraphEdge>,
    val sharedEntities: List<String>,
    val summaryNarrative: String,
    val confidence: Double,
    val uncertainty: String
)

/**
 * Lightweight local Cross-Channel Threat Graph (Directive 018 Part 11).
 * Connects MESSAGE, URL, DOMAIN, QR_PAYLOAD, PAYMENT_IDENTIFIER, CALL_SESSION, REQUESTED_ACTION,
 * and PROTECTIVE_ACTION strictly via shared normalized entities or repeated coercive action chains
 * — NEVER inferring correlation solely from nearby timestamps.
 */
class LightweightThreatGraph(private val maxNodes: Int = 250) {
    private val nodesById = linkedMapOf<String, ThreatGraphNode>()
    private val edges = mutableListOf<ThreatGraphEdge>()

    @Synchronized
    fun addOrGetNode(type: ThreatNodeType, canonicalValue: String, timestampMs: Long = System.currentTimeMillis()): ThreatGraphNode {
        val norm = canonicalValue.trim().lowercase()
        val key = "${type.name}:$norm"
        nodesById[key]?.let { return it }
        if (nodesById.size >= maxNodes) {
            val firstKey = nodesById.keys.firstOrNull()
            if (firstKey != null) nodesById.remove(firstKey)
        }
        val created = ThreatGraphNode(key, type, canonicalValue.trim(), timestampMs)
        nodesById[key] = created
        return created
    }

    @Synchronized
    fun linkObservation(
        sourceChannelType: ThreatNodeType,
        sourceId: String,
        extractedUrl: String? = null,
        extractedDomain: String? = null,
        extractedVpa: String? = null,
        requestedAction: String? = null,
        protectiveActionTaken: String? = null,
        timestampMs: Long = System.currentTimeMillis()
    ): CoordinatedClusterSummary? {
        val srcNode = addOrGetNode(sourceChannelType, sourceId, timestampMs)
        val connectedNodes = mutableListOf(srcNode)
        val newEdges = mutableListOf<ThreatGraphEdge>()

        extractedUrl?.takeIf { it.isNotBlank() }?.let { url ->
            val uNode = addOrGetNode(ThreatNodeType.URL, url, timestampMs)
            connectedNodes.add(uNode)
            newEdges.add(link(srcNode, uNode, ThreatEdgeType.CONTAINS_URL, 0.98, "Observation directly contains URL $url"))
            extractedDomain?.takeIf { it.isNotBlank() }?.let { dom ->
                val dNode = addOrGetNode(ThreatNodeType.DOMAIN, dom, timestampMs)
                connectedNodes.add(dNode)
                newEdges.add(link(uNode, dNode, ThreatEdgeType.MATCHES_DESTINATION, 0.98, "URL resolves syntactically to host $dom"))
                newEdges.add(link(srcNode, dNode, ThreatEdgeType.REFERENCES_ENTITY, 0.95, "Observation references domain $dom"))
            }
        }
        extractedVpa?.takeIf { it.isNotBlank() && '@' in it }?.let { vpa ->
            val pNode = addOrGetNode(ThreatNodeType.PAYMENT_IDENTIFIER, vpa, timestampMs)
            connectedNodes.add(pNode)
            newEdges.add(link(srcNode, pNode, ThreatEdgeType.REQUESTS_PAYMENT, 0.95, "References UPI handle $vpa"))
        }
        requestedAction?.takeIf { it.isNotBlank() }?.let { act ->
            val aNode = addOrGetNode(ThreatNodeType.REQUESTED_ACTION, act, timestampMs)
            connectedNodes.add(aNode)
            newEdges.add(link(srcNode, aNode, ThreatEdgeType.REPEATS_REQUEST, 0.85, "Demands requested action: $act"))
        }
        protectiveActionTaken?.takeIf { it.isNotBlank() }?.let { pact ->
            val paNode = addOrGetNode(ThreatNodeType.PROTECTIVE_ACTION, pact, timestampMs)
            connectedNodes.add(paNode)
            newEdges.add(link(srcNode, paNode, ThreatEdgeType.RELATED_TO_INCIDENT, 1.0, "Executed/proposed protective action $pact"))
        }

        // Check if any target entity (URL, DOMAIN, PAYMENT_IDENTIFIER, REQUESTED_ACTION) already links to a DIFFERENT prior observation
        val ownNodeIds = connectedNodes.map { it.nodeId }.toSet()
        val newEdgeIds = newEdges.map { it.edgeId }.toSet()
        val pivotTargets = connectedNodes.filter {
            it.type in setOf(ThreatNodeType.DOMAIN, ThreatNodeType.URL, ThreatNodeType.PAYMENT_IDENTIFIER, ThreatNodeType.REQUESTED_ACTION)
        }
        val peerEdges = pivotTargets.flatMap { target ->
            edges.filter { e -> e.edgeId !in newEdgeIds && e.toNodeId == target.nodeId && e.fromNodeId !in ownNodeIds }
        }.distinctBy { it.edgeId }

        if (peerEdges.isEmpty()) return null

        val peerSources = peerEdges.mapNotNull { nodesById[it.fromNodeId] }.distinctBy { it.nodeId }
        val sharedEntities = pivotTargets.filter { pt -> peerEdges.any { it.toNodeId == pt.nodeId } }.map { it.canonicalValue }
        if (sharedEntities.isEmpty() || peerSources.isEmpty()) return null

        val incidentNode = addOrGetNode(ThreatNodeType.INCIDENT, "INC-${sharedEntities.first().hashCode().toUInt()}", timestampMs)
        val incEdges = (peerSources + srcNode).map { obs ->
            link(obs, incidentNode, ThreatEdgeType.CORROBORATES_EVIDENCE, 0.90, "Shares verifiable entities: ${sharedEntities.joinToString()}")
        }
        return CoordinatedClusterSummary(
            incidentId = incidentNode.canonicalValue,
            nodes = (connectedNodes + peerSources + incidentNode).distinctBy { it.nodeId },
            edges = (newEdges + peerEdges + incEdges).distinctBy { it.edgeId },
            sharedEntities = sharedEntities.distinct(),
            summaryNarrative = "Correlated ${(peerSources + srcNode).distinctBy { it.nodeId }.size} interactions via shared entities: ${sharedEntities.joinToString(", ")}.",
            confidence = 0.90,
            uncertainty = "Graph correlates matching entities across channels; external actor attribution remains unverified offline."
        )
    }

    private fun link(from: ThreatGraphNode, to: ThreatGraphNode, rel: ThreatEdgeType, conf: Double, rationale: String): ThreatGraphEdge {
        val existing = edges.firstOrNull { it.fromNodeId == from.nodeId && it.toNodeId == to.nodeId && it.relation == rel }
        if (existing != null) return existing
        val edge = ThreatGraphEdge(fromNodeId = from.nodeId, toNodeId = to.nodeId, relation = rel, confidence = conf, rationale = rationale)
        edges.add(edge)
        return edge
    }

    @Synchronized
    fun nodeCount(): Int = nodesById.size

    @Synchronized
    fun edgeCount(): Int = edges.size

    @Synchronized
    fun clear() {
        nodesById.clear()
        edges.clear()
    }
}
