#ifndef WHITEDNS_UMBRELLA_H
#define WHITEDNS_UMBRELLA_H

// WhiteDNS Core C++17 Security Library — Public Umbrella Header
// Zero-deletion, research-grounded DNS security, forensics, graph intel,
// tunneling/homograph detection, cryptographic hardening, and automation.

#include "whitedns/core/AdvancedGraphTda.h"
#include "whitedns/core/AutomationEngine.h"
#include "whitedns/core/CryptoHardening.h"
#include "whitedns/core/DnsKnowledgeGraph.h"
#include "whitedns/core/DnsMath.h"
#include "whitedns/core/DnssecPath.h"
#include "whitedns/core/FabricMath.h"
#include "whitedns/core/FaultReport.h"
#include "whitedns/core/GraphIntel.h"
#include "whitedns/core/LiveRuntime.h"
#include "whitedns/core/OdohLeakModels.h"
#include "whitedns/core/PassiveIngest.h"
#include "whitedns/core/PoisonClassifier.h"
#include "whitedns/core/PoisonProof.h"
#include "whitedns/core/SiemExport.h"
#include "whitedns/core/StatDetect.h"
#include "whitedns/core/ThreatEngine.h"
#include "whitedns/core/ThreatIntelSync.h"
#include "whitedns/core/Topology.h"
#include "whitedns/core/TunnelingGuard.h"
#include "whitedns/core/Wire.h"

#define WHITEDNS_LIBRARY_VERSION_MAJOR 1
#define WHITEDNS_LIBRARY_VERSION_MINOR 2
#define WHITEDNS_LIBRARY_VERSION_PATCH 0

#endif // WHITEDNS_UMBRELLA_H
