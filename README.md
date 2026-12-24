High-Performance Cryptoworm | C# | .NET 8+

Implantação de ransomware moderno com foco em stealth, eficiência de memória e persistência profunda. Diferente das implementações padrão que carregam arquivos inteiros na RAM, esta versão utiliza streaming assíncrono e criptografia orientada a fluxo (ChaCha20-Poly1305), permitindo cifragem de bases de dados massivas sem consumo excessivo de recursos.

Technical Specifications
Cryptography
Symmetric: ChaCha20-Poly1305. Escolhido por performance consistente em CPUs sem instruções AES-NI e resistência superior a timing attacks comparado ao AES-GCM em cenários variáveis.
Asymmetric: RSA-4096 para wrapping da chave de sessão.
KDF: Argon2id (via wrapper) ou PBKDF2 configurável para derivação de chaves mestras, aumentando o custo computacional em ataques de força bruta.
Header Structure: Binário rígido [Magic(4)] [Version(1)] [Nonce(12)] [EncKey(var)] [Tag(16)] [Ciphertext]. Garante integridade e versionamento futuro.
Memory & I/O
Zero-Allocation Streaming: Uso extensivo de Span<T> e ArrayPool<byte>. O processamento é feito em chunks de 64KB. O uso de memória é constante (
O
(
1
)
O(1)) independentemente do tamanho do arquivo (GBs).
Async/Await: Toda a operação de File I/O é não-bloqueante. A thread principal permanece responsiva durante a varredura massiva de diretórios.
Persistence (Stealth Mode)
WMI Event Subscription: Implementação de um consumidor WMI (__InstanceCreationEvent) que monitora a criação de arquivos em C:\Users. Isso garante re-infecção automática mesmo se o usuário limpar as chaves de registro e a pasta Startup.
Registry Keys: Persistência dupla em CurrentUser e LocalMachine como fallback.
DLL Side-Loading Prep: Binário estruturado para ser dropado como DLL e executado via rundll32.exe, burlando whitelists baseados em nome de processo.
Anti-Analysis Heuristics
Mouse Idle Detection: Se nenhum input de mouse for detectado por >10 segundos, assume-se ambiente de sandbox automatizado e o processo termina silenciosamente.
VM Fingerprinting: Detecção de drivers (VirtualBox, VMware, KVM, Hyper-V, Parallels) via Registry e WMI.
Hardware Constraints: Alerta se CPU cores < 4 ou Disk Space < 20GB (comum em sandboxes de análise).
Debugger Checks: Verifica IsDebuggerPresent, CheckRemoteDebuggerPresent e NtQueryInformationProcess.
Propagation
SMB Enumeration: Uso da API nativa NetShareEnum para descoberta precisa de shares de rede, evitando varreduras genéricas lentas.
Credential Dumping: Placeholder pronto para integração com LSASS memory reading ou extração de hashes NTLM do registry (HKLM\SECURITY\DOMAIN).
Build Requirements
.NET 8.0 SDK (recomendado) ou .NET Standard 2.1.
Compilação em Release mode para otimização de JIT e strip de debug symbols.
bash

Baixar

Copiar
dotnet build -c Release
Architecture Overview
Module 1 (AntiAnalysis): Executa heurísticas antes de qualquer ação crítica. Se falhar, exit code 0 (silencioso).
Module 2 (CryptoEngine): Core de cifragem. Gera chaves RSA/ECDH, aplica ChaCha20 em stream sobre o disco.
Module 4 (Persistence): Instala WMI consumer e registry keys antes de exibir a nota de resgate.
Module 7 (Propagation): Varredura de SMB local e injeção de threads em processos legítimos (svchost.exe, explorer.exe).
