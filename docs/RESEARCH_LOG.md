# Checkpoint log

2026-12-08：**Sample verified**：从已验证的十节点 JSON/字符串构造边界继续执行三条原始 callback。
第九条和第十条均为 `+0x347f60` memcpy adapter，分别复制 64 和 296 字节并返回；源、目标、
descriptor、锁和 JSON 状态保持，第二条目标是已析构构造对象复用的栈存储，二者均使用显式 PLT
byte-copy provider，匹配 libc memcpy body 未执行。第十一条 `+0x26cc60` 返回，执行一次继承的
realtime `clock_gettime` provider，独立毫秒转换和 descriptor 8 字节结果写入通过，真实 OS clock
和匹配 libc clock body 未执行。三条 callback 均恢复 caller 状态且没有新增 SVC/JNI/provider。
下一停点为第十二条 `+0x347f60`，尚未进入。完整 suffix return、standalone signer 和线上接受仍未验证。
脱敏摘要见 [`vm9_native_171_post_json_memcpy_clock_continuation_dynamic_20261208.json`](../platforms/bytedance/tomato/evidence/vm9_native_171_post_json_memcpy_clock_continuation_dynamic_20261208.json)，
离线校验器为 [`verify_vm9_native_171_post_json_memcpy_clock_continuation_dynamic_20261208.py`](../platforms/bytedance/tomato/python/verify_vm9_native_171_post_json_memcpy_clock_continuation_dynamic_20261208.py)。

2026-12-08：**Sample verified**：在同一受控回放中继续执行第十二条 callback。原始
`+0x2884d8 -> +0x347f60` memcpy adapter 复制 16 字节并返回，983 个指令观察点、73 个
写入观察点，源、目标、descriptor、锁和 JSON 状态保持，未新增分配或显式服务；仍使用继承的
显式 PLT byte-copy provider，匹配 libc memcpy body 未执行。下一条 callback 已解析为
`+0x2889c4 -> +0x2a3378`，但按边界策略尚未进入；wrapper/target 代码与原始库匹配，参数已映射
但未与保留对象或已跟踪分配关联。当前 native suffix return、完整 standalone signer 和线上接受
仍未验证。脱敏摘要见 [`vm9_native_171_post_json_memcpy_clock_twelfth_dynamic_20261208.json`](../platforms/bytedance/tomato/evidence/vm9_native_171_post_json_memcpy_clock_twelfth_dynamic_20261208.json)，
离线校验器为 [`verify_vm9_native_171_post_json_memcpy_clock_twelfth_dynamic_20261208.py`](../platforms/bytedance/tomato/python/verify_vm9_native_171_post_json_memcpy_clock_twelfth_dynamic_20261208.py)。

2026-12-08：**Sample verified**：在同一受控回放中执行第十三条 protobuf size callback
`+0x2889c4 -> +0x2a3378`。原始 callback 返回并在 descriptor `+16` 处完成一次精确 8 字节
结果写入；观察到 7,987 个指令点、384 次写入、5 个 message、104 个字段描述、47 个输入区间，
并使用 22 次继承的 strlen 服务。独立的有界 wire size 与 native 返回值及 descriptor 结果一致，
protobuf schema、字符串和输入区间在返回时保持，bytes payload 未被 size observer 解引用；没有
新增分配或显式服务。下一条 callback 为 `+0x2889e0 -> +0x248dd8` 字符串填充入口，wrapper/target
代码匹配原始库，但第二参数当前未映射，因此按策略停在 VM call 前。当前 native suffix return、
完整 standalone signer 和线上接受仍未验证。脱敏摘要见 [`vm9_native_171_post_json_memcpy_clock_protobuf_size_dynamic_20261208.json`](../platforms/bytedance/tomato/evidence/vm9_native_171_post_json_memcpy_clock_protobuf_size_dynamic_20261208.json)，
离线校验器为 [`verify_vm9_native_171_post_json_memcpy_clock_protobuf_size_dynamic_20261208.py`](../platforms/bytedance/tomato/python/verify_vm9_native_171_post_json_memcpy_clock_protobuf_size_dynamic_20261208.py)。

2026-12-08：**Sample verified**：在匹配 Metasec/Bionic 版本上重跑了现有动态后续链。
gettimeofday syscall 169 已执行并返回，随机 getter `+0x26cc8c` 通过原始 wrapper 返回，
随后 VM 间接 callback 解析到 `+0x32a444`；共享 reader 返回后，连续 8 个 reader callback
均已返回（8566 个指令点，新增 malloc=2），再继续 16 个 scope callbacks 均已返回
（18689 个指令点，7 对新 scope 完成，malloc/free/gc/flush 增量为 0）。这些运行复核了
已有证据链并未取得新的 suffix return；当前 native suffix return、完整 signer 和线上接受仍未验证。

同一运行继续完成 post-scope configuration continuation：32 个 callback 返回，45352 个指令点，
allocator 增量为 malloc=12、free=7、gc/flush=0，5 个 inherited memcpy 范围逐字节匹配，
destructor registration 增量为 1，Java dispatch 仍为显式 synthetic NULL-result provider。
该终点仍停在 VM resume 前，当前 native suffix return、完整 signer 和线上接受没有验证。

随后复核 dynamic linker continuation：getpid ABS64 import 绑定后执行匹配 Bionic wrapper，
原始 syscall 172 返回 919；getppid import 继续执行，13 个 callback 返回，synthetic syscall
173 返回 17，均保持 descriptor、SP、X19-X29 和账本约束。该链最终仍停在 VM resume 前，
没有把 NULL callback 替换成伪造目标，也没有宣称完整 suffix return、signer 或线上接受。

继续复核 getppid 之后的 VM 链：thread-pointer callback（2269 指令点）、JNI provider
（1887 指令点、8 项 native controls）、locked getter（1804 指令点）、string constructor
（771 指令点）、tree pointer（987 指令点）、string destructor（2374 指令点）均返回。
三次 default-string constructor、post-defaults string/u32 lookup/destructor 也分别返回；
identifier seed boundary、fopen failure 和 formatter return 均通过 native controls 与 rollback
校验。所有这些运行仍在各自 VM resume 前停止，current native suffix return 仍未验证。

identifier publication 后的 VM boundary 已执行；allocation、heap-string constructor、diagnostic
scope entry、small allocation、scope leave、formatter、clone/append、MD5 reference、CRC、
counter/free、MD5 delete 和 scope leave 均通过当前 ELF/Bionic verifier。随后 TLS、environment
helper、atomic/sixth/seventh/eighth numeric fields 与 CRC constructor 也完成复核。所有新增段均
保留显式 provider 和 rollback 约束，仍未取得完整 native suffix return 或 signer 结果。

post-CRC JSON continuation 也已复核：JSON suffix window 完成 3 callbacks，field-flow 完成 2
suffix callbacks，format5 完成 1 formatted string，随后创建 9 个 JSON children 和 1 个 numeric
string。各段的损坏证据拒绝、native controls 与 allocator/ownership 约束通过；当前完整 suffix
return、standalone signer 和线上接受仍未验证。

2026-12-08：**Sample verified**：使用匹配的 Metasec/Bionic（哈希分别为
`712384bd0e310fded0ae9b6441c2a264dd356dfaf1ef42d2ebc3c790fdd9269c` 和
`d2376df6d2ac3e0213f85e3614c4c7ad1d28c84c44926058d5c1b95c855563db`）运行当前
suffix 捕获驱动，在第一个未允许的主镜像 SVC `+0x271dbc` 前生成了真实
UCP2 CPU/映射 checkpoint。边界为 syscall 169（`gettimeofday`），尚未进入
SVC handler；观察器仍记录原 suffix digest 停止点 `+0x286e10`，allocator ledger
有 723 个事件。checkpoint 有 11 个映射，压缩大小 1,771,207 字节，压缩哈希为
`e0dcbe8399617bdb06a313cb71584e2b8030fd2a759333735cdabdbb3d91ebac`。公开摘要见
[`vm9_native_171_pre_first_unpermitted_svc_checkpoint_20261208.json`](../platforms/bytedance/tomato/evidence/vm9_native_171_pre_first_unpermitted_svc_checkpoint_20261208.json)。

该产物把当前阻塞从“只能重跑祖先链直到计数断言”推进为“有来源、可校验的第一个
未接通 provider 边界”。它仍是 controller-bound checkpoint：allocator/JNI Python
状态未序列化，`resumable=false`，不能宣称跨进程独立续跑；第五个主镜像 SVC、目标
`+0x286ec8`、suffix native return 和完整 signer 仍未验证。私有二进制 checkpoint
不提交到公开仓库。

2026-12-07：checkpoint codec 增加显式 opt-in 的 UCP3 controller 状态段。只有同时
提供 `checkpoint_state_schema`、`checkpoint_export_state()` 和
`checkpoint_import_state()` 的 controller 才能捕获状态；状态使用受限 canonical
JSON、zlib 和 SHA-256，禁止 pickle controller。恢复必须显式传入
`restore_controller_state=true`，导入后重新核对 identity/version、ledger 和 boundary，
若导入后的边界不匹配则回滚到导入前状态，再恢复 CPU/映射。默认 UCP2 及未实现接口的 controller 仍保持
`controller_state_restored=false`、`resumable=false`；摘要和 digest 只提供一致性校验，
不提供认证或防篡改保证。捕获期间仍要求调用方让 controller 处于静止状态；导出前后
快照若发生变化会拒绝生成 checkpoint。若 CPU 映射、写页或 context 恢复失败，已导入
的 controller 状态也会回滚并重新校验绑定。
恢复失败时新建的 Unicorn 映射也会被清理，避免留下半成品地址空间。
checkpoint 自身的区域表也必须是互不交叠的地址区间；重复或交叠区域会在解码阶段拒绝。
controller 在整个 CPU context/映射读取期间发生变化也会使捕获失败。
恢复覆盖已有 Unicorn 映射时，会在导入 controller 前保存受 `MAX_ROLLBACK_BYTES`
限制的原始字节和 CPU context；写入或 context 恢复失败会回写这些字节、恢复
context、清理新映射并回滚 controller，超过上限则在导入前拒绝恢复。读取这份
回滚快照期间若 controller 发生变化，也会在导入前拒绝恢复。
新建映射的 `mem_unmap()` 清理失败也会显式报告为恢复回滚失败，不再静默吞掉残留地址空间。
未实现 controller 状态导入接口的 UCP2 恢复仍只能在并发突变时安全拒绝并回滚 CPU；
它无法回滚外部 Python controller 本身，因此不宣称无状态 controller 的全局事务原子性。

2026-12-07：先尝试用工作区外的 `libmetasec_ml_71332.so` 和私有运行目录
`libc.so` 重放静态 suffix verifier。Metasec 哈希与证据要求一致，Bionic 哈希为
`78d745c10b5765230482dd19c73cbe66e567a34877194f0a393e73e4eac468f7`，而该证据要求
`d2376df6d2ac3e0213f85e3614c4c7ad1d28c84c44926058d5c1b95c855563db`；verifier 因 fresh
ELF binding 不一致而拒绝。该结果是版本 provenance 阻断，不是 suffix native 行为结论。
随后在工作区根目录发现 `_vlibc.so`，SHA-256 为要求的
`d2376df6d2ac3e0213f85e3614c4c7ad1d28c84c44926058d5c1b95c855563db`；与匹配的
Metasec ELF 一起重跑静态 suffix verifier 成功（214 个指令字、2 个未解码 word、
7 项篡改拒绝）。尝试直接运行 post-digest 动态边界时，冻结 verifier 先因历史
`source_fingerprints` 不一致拒绝；绕过该冻结校验执行当前 `run()` 的 fresh replay
在约 116 MB 工作集时未产出边界报告，随后停止以避免资源继续累积。因此匹配 provider
已解决，但第五个 SVC、当前 suffix 返回和完整 signer 仍没有 native runtime 证据。
随后在临时 worktree 中尝试按冻结指纹拼接历史源码：context verifier 来自提交
`382db26`，suffix owner `vm9_request_transform.py` 来自 `0204c81`；更早的配置
suffix owner 还要求 `71cc2a72…` 指纹，该文件版本不在现有 Git 历史中。混合源码仍在
所有五项冻结源码指纹均已满足后，混合 replay 确实进入 native 执行；工作集增长到约
139 MB，仍未产出第五个 SVC 边界报告，随后按资源阈值停止。因此没有生成新的动态
SVC 或 suffix 返回证据。

同日使用当前 `checkpoint_codec` 对私有 callback-53 UCP2 checkpoint 做只读兼容性验证：
压缩哈希 `56d8440ef716961c91e3e55670d0be78df77c8db60e482c993557316acf4d9a7` 与元数据一致，
`verify_checkpoint()` 通过 11 个区域校验，匹配 controller identity/version 后在空 Unicorn
实例中恢复 11 个映射并返回 `mapped_regions=11`。该操作没有执行 native 指令，且
`controller_state_restored=false`、`resumable=false`；它证明的是历史 checkpoint 格式
兼容和 CPU/映射重建，不证明 callback-53 父链返回。

2026-12-07：checkpoint codec 现在把恢复结果分成 controller 校验和 controller
状态恢复两层。checkpoint 元数据及 `restore_cpu()` 返回值明确标记
`controller_state_restored=false`、`resumable=false`；`bind_controller()` 仍只校验
同版本 controller 的 ledger/boundary 摘要，不序列化 allocator/JNI Python 对象图。
这避免把 CPU/映射恢复误读为可跨进程独立续跑；在实现受限、版本化的 controller
导出/导入协议前，恢复工具继续拒绝无绑定或状态不一致的 controller。

2026-12-06：**Private controlled restore**：在匹配 `tomato-native-reader-20261206`
与 `callback53-context-v1` 的 replay controller 环境中，真实 callback-53
checkpoint 完成两阶段绑定、CPU/映射恢复并执行 wrapper/target。恢复前后
`callback53.json` SHA-256 均为
`a67ddf72e8a18b52daf92430d9394f3c5c70e0d64da1eb2af43a045a699ec521`；wrapper
与 target 各进入一次，返回 PC 为 `0x16aa4c`，`x0=325940176`，观察 156 条
指令、28 次原生写入。checkpoint 包含 11 个映射、987 个 allocator events 和
320 个 live allocations。该结果证明的是绑定 ledger/boundary 摘要的受控恢复
与 callback-53 执行；allocator/JNI Python 对象图没有序列化，不能推出无父链
replay 独立续跑、完整父级投影、当前 suffix 返回或完整 signer。公开 suffix
verifier 的 `current_native_suffix_return_verified` 等结论保持不变。公开摘要见
[`callback53_controlled_checkpoint_restore_20261206.json`](../platforms/bytedance/tomato/evidence/callback53_controlled_checkpoint_restore_20261206.json)。

2026-12-06：新增 **Static only** suffix continuation 记录。验证器从真实 ELF
绑定 `+0x286e10` 后的 selector/bridge 和第五个主镜像 SVC `+0x286ec8`
（字节 `010000d4`），并静态覆盖 `+0x286f10..+0x287160` 的 16 字节
sized string、版本读取、时间字段、substring/append、transform、printf、释放、
canary 返回路径；`+0x287168` 标为下一个 metadata 函数入口。全范围共绑定 214
个 4 字节 words，其中 `+0x286ecc` 和 `+0x287070` 的 landing word 保留为不可解码原始字节，
没有伪装成指令；备用 `+0x287074 svc #0` 也只作静态存在记录。静态 verifier
fresh replay 通过并拒绝 7 项篡改。第五个 SVC 未执行，sized string、版本读取和
当前 suffix 返回仍未取得 native runtime 证据。现有四-SVC replay 在旧的
`+0x271dbc` 边界停止；尝试捕获 `+0x286ec8` 前 checkpoint 时工作集约 137 MB
仍未到达目标，已终止。冻结 post-digest 记录还绑定历史 `context_load`/
`vm9_request_transform` 源指纹，不能用当前依赖图 fresh replay；该限制不解释为
native 行为失败。见[静态 continuation 验证器](../platforms/bytedance/tomato/python/verify_vm9_native_171_suffix_continuation_static_20261206.py)
和[静态 continuation 证据](../platforms/bytedance/tomato/evidence/vm9_native_171_suffix_continuation_static_20261206.json)。

2026-12-06：只读复核已有 `gettimeofday` 动态记录通过：冻结 evidence 校验
拒绝 10 项篡改，记录一次显式 syscall 169、四个继承 main-image SVC 加第五次
动态 gettimeofday，并在 `+0x288648` 间接 callback 前停止。该记录使用明确的
synthetic timeval 和 late-JNI provider，不执行 ART/JVM，也不证明当前 suffix
返回。尝试用当前代码 fresh replay 会重新累积完整祖先链；工作集约 129 MB、
尚未到达新边界时已停止。旧的 post-digest SVC 边界 verifier 仍因历史
`context_load` 源指纹不一致而在 replay 前拒绝，因此这些记录只能作为有来源标记
的历史 bounded evidence，不能替代当前 `+0x286ec8` continuation runtime 证据。

2026-12-06：第 53 条返回继续保持未验证。完整父链回放曾在低性能主机上运行数十分钟至数小时，
没有进入第 53 条或写出返回报告；本轮停止了无产出的长跑。私有驱动接入已测试的
`compact_replay_observers`，释放已完成回调的临时 trace/write 缓冲；同时将 checkpoint codec
改为按映射分块压缩，避免捕获时同时保留完整映射、pickle 和压缩副本。codec 往返、controller
绑定保护、部分重叠拒绝、Python 编译（770 文件）通过；公开扫描器因仓库扫描超过本轮 30 秒预算
被中止，未标记为通过。该优化不产生新的运行证据，也不改变第 52 条或第 53 条的结论。

2026-12-06：复用了当前 admission 的 descriptor、object、source 数值地址执行 wrapper-target
控制。wrapper 与 target 均进入，参数绑定正确，申请 33 字节并返回新 payload；由于
当前报告未导出源字节，对象和源串内容仍为 synthetic，结果不替代冻结链第 53 条返回
证据。见[同地址拓扑控制摘要](../platforms/bytedance/tomato/evidence/callback53_same_address_topology_control_20261206.json)。

旧的 post-defaults 记录还保存了同一 object 地址 `0x7004d1d8` 的源串长度和摘要，
但旧源指针为 `0x126a1330`，当前第 53 条源指针为 `0x126a1038`。对象地址相同
不代表源分配相同；旧源串因此不能复用，当前源字节仍是返回验证的缺口。见[源地址
来源对照](../platforms/bytedance/tomato/evidence/callback53_source_provenance_non_reuse_20261206.json)。

2026-12-05：**Sample verified**：在冻结的第 51 条返回状态上继续执行原生第 52 条
回调 `+0x288540 -> +0x26c9d0`。回调返回 `X0=0`，SP 与 X19-X29 恢复，
并在 `+0x16aa4c` 前停下；下一边界解析为第 53 条
`+0x2885d0 -> +0x248344`，未进入。当前作用域只写入一次 8 字节槽
（`+0x26c9dc`），88 字节存活堆对象逐字节保持；匹配的 libc 解锁将 mutex
从 `0x4001` 变为 `0x4000` 并清除 owner。回调段观察 54 个指令点和 8 次写入，
返回后调度观察 679 个指令点和 51 次写入；allocator 事件保持 987，存活分配保持
320。6 项基础损坏、3 项作用域／mutex 语义反例及父报告替换反例均被拒绝，
父报告 SHA-256 已核对。完整父级投影仍未验证，因为旧的第三十七条终结器
`stop_reason` 断言仍失败；本条结论来自直接返回与随后边界观察。

首次启动时仅发生 Python 模块导入递归深度错误，原生回放尚未开始；本次重放在
进程本地将递归上限设为 3000 后完成。另有 88 字节对象布局的静态线索：首指针与
`image+0x35ba78`、`+0x28` vtable 与 `image+0x34f5f8` 匹配现有配置布局，
但没有证明当前分配由该构造函数直接产生，也没有确认业务类型或所有权，故证据等级
仍为 `Static only`。见[第 52 条回调证据](../platforms/bytedance/tomato/evidence/callback52_live_heap_object_scope_leave_checkpoint_20261205.json)。

第 53 条后续探针已在同一冻结链中解析并停在 `0x10bad8`：包装器
`+0x2885d0`、目标 `+0x248344` 均未进入。四次完整返回尝试在祖先回放到达该入口前
因低资源主机工作集累计超过阈值而停止；没有观察到第 53 条 native 目标失败，
因此第 53 条返回仍未验证。历史上相同目标的旧构造回放曾记录 157 个指令点和
28 次写入，但该记录不作为本次返回证据。下一步需从第 52 条边界恢复跨进程
checkpoint，避免重新累积整条祖先链。

2026-12-06：完成第 53 条目标函数的独立 native 控制样本。使用相同 ELF/libc
版本，在新建 Unicorn 页面中直接执行 `+0x248344`，准备 24 字节对象和 32 字节
NUL 结尾源串。目标真实申请 33 字节，执行对象字段写入并复制完整源串（含 NUL）；
观察到 10 次写入，SP/返回路径由原生控制器处理。该样本验证目标函数代码路径和
allocator 行为，使用了独立对象与源串，不能作为冻结链第 53 条当前返回证据。见
[目标函数控制摘要](../platforms/bytedance/tomato/evidence/callback53_target_function_control_20261206.json)。

随后执行了完整 wrapper `+0x2885d0 -> +0x248344` 独立控制。descriptor 参数绑定
正确，wrapper 与 target 均进入，真实申请 33 字节并返回新 payload 指针；观察到
32 个指令点和 10 次写入。该控制使用新建对象／源串页面，仍不替代冻结链第 53 条
当前返回证据。见[wrapper-target 控制摘要](../platforms/bytedance/tomato/evidence/callback53_wrapper_target_control_20261206.json)。

随后尝试了同一进程直接从第 52 条边界继续第 53 条，并在边界切换时清空前序
观察器缓存；该方案仍在到达第 53 条前达到约 110 MB 工作集后停止，未观察到
第 53 条 native 目标失败或返回。资源限制记录在公开证据的
`direct_boundary_attempt` 中；后续必须实现磁盘 checkpoint，而不是重复整链重放。

2026-12-06：新增受控 Unicorn checkpoint 编解码器与 synthetic round-trip 测试。
编解码器保存 context、映射区权限和完整字节，并校验压缩快照哈希；恢复操作在
未绑定 allocator/JNI 控制器时明确拒绝。测试覆盖字节、寄存器恢复和未绑定恢复拒绝，
但尚未把真实第 53 条运行状态写入磁盘：当前连续祖先链仍在边界前达到约 100 MB
工作集，真实 checkpoint 采集仍待拆除更深层观察器缓存后完成。

同日新增第 53 条入口与历史构造回放的字段级对照。当前入口游标为 `0x10bad8`，
包装器和目标分别为 `+0x2885d0`、`+0x248344`，三者均未进入；历史同目标记录
返回 157 个指令点、28 次写入，并完成 33 字节字符串分配。两者目标偏移一致，但
历史返回仍只作参考，当前第 53 条返回没有被验证。见[第 53 条历史对照摘要](../platforms/bytedance/tomato/evidence/callback53_historical_constructor_reference_20261206.json)。

2026-11-21：**Sample verified**：同一 Unicorn CPU 执行已解析的
`+0x32a444` 共享读锁回调。原版锁/解锁 helper 正常返回，接收对象 `+0x88`
的四字节读者数 0→1，观察的 `0x90` 字节对象内其余字节完全保留。
核对原生 canary 保存、SP 与 X19-X29 恢复及原版 `ret`，回到
`+0x16aa4c` 并停在本次 caller 指令执行之前；分配、服务、JNI 与 SVC
账本相对旧解析边界不变。23 项损坏证据拒绝通过，捕获与 fresh 原生重放
逐字段完全一致。未把原生内存作为 Python
模型输入，也未新增 provider；既有共享读锁模型仍由 `vm9_objects` 持有。
本次仅覆盖无竞争分支，等待/写者分支、物理 PAC 验证、后续 VM 执行、完整
suffix 返回、完整 signer、Android 实机与线上接受均未验证。见
[回调返回证据](../platforms/bytedance/tomato/evidence/vm9_native_171_shared_reader_return_dynamic_20261121.json)
及[验证器](../platforms/bytedance/tomato/python/verify_vm9_native_171_shared_reader_return_dynamic_20261121.py)。

2026-11-21：**Sample verified**：随机 getter 包装器返回后，当前原生 VM 从
`+0x16aa4c` 恢复，857 次指令观察到达下一 `+0x16aa48 blr x8`，目标为
`+0x2885e0`。续跑该三指令跳板，在 `+0x2885e8 br x1` 前解析出
descriptor 首字为 `+0x32a444`，第二字与实际 X0 参数一致；尚未执行该目标。
两份冻结证据分别拒绝 6/8 项篡改，解析边界的 fresh 原生重放与旧证据完全相同。
该边界仍使用既有 OS/JNI 控制，不证明 suffix 返回、完整 signer、普通 Cronet
六头、Android 实机或线上接受。见[下一调用证据](../platforms/bytedance/tomato/evidence/vm9_native_171_next_vm_indirect_call_dynamic_20261121.json)、
[回调解析证据](../platforms/bytedance/tomato/evidence/vm9_native_171_resolve_next_vm_callback_dynamic_20261121.json)
及[解析验证器](../platforms/bytedance/tomato/python/verify_vm9_native_171_resolve_next_vm_callback_dynamic_20261121.py)。

2026-11-21：**Sample verified**：当前原生 `+0x288648` 回调目标为
`+0x26cc8c` 随机 getter，warm guard 为 1。同一 Unicorn CPU 动态执行
原生 getter和匹配 Bionic `rand` PLT `+0x348020`；原包装器随后在
`+0x28864c` 将返回 `W0` 写入对象 `+8`，填充保持不变。canary 在
`+0x26cca4` 保存后于 `+0x26cca8` 核验。续跑执行包装器 `ldp/ret`
（`+0x288650/+0x288654`），到达 VM dispatch 恢复点 `+0x16aa4c`，并停在
该 caller 指令之前。两份证据分别拒绝 5 项和 6 项篡改；捕获与 replay 完全一致；
无新增时钟/随机 provider，原生内存未作 Python 模型输入。caller body、下一 AST
callback、清理、suffix 返回、普通 Cronet 六头、完整 signer、Android 实机和线上
接受仍未验证。见[callback 证据](../platforms/bytedance/tomato/evidence/vm9_native_171_random_callback_dynamic_20261121.json)、
[VM 返回证据](../platforms/bytedance/tomato/evidence/vm9_native_171_random_wrapper_return_dynamic_20261121.json)
及[验证器](../platforms/bytedance/tomato/python/verify_vm9_native_171_random_wrapper_return_dynamic_20261121.py)。

2026-11-20：当前 suffix 常量字符串、原始 MD5、引用赋值/临时释放通过。
原版 scratch/header 参数和 16 字节字符串/摘要，引用计数 1→2→1、
五次 17/24/17/48/4 字节分配、诊断表单槽/新锁对象及八次平衡锁操作
全部核对；其余旧状态保留，无新服务/JNI/SVC。停在 `+0x286e10`。
两基址八种声明输入的 16 组原版/现有源码前缀对照、四组新旧 CLI、
四种错误 CLI、13 条指令及 156 项损坏证据拒绝通过。当前原生字节
仅核对原生契约，不输入 Python 模型。普通六头与完整 signer 尚未闭合。
见[摘要证据](../platforms/bytedance/tomato/evidence/vm9_native_171_suffix_digest_20261120.json)。

2026-11-20：当前 suffix 实际入口与三组 lazy constant 初始化通过。
原版 wrapper/body、selector、三次 decoder 调用及 release store 连接到
现有 owner 的独立 ELF 结果，输入帧与旧状态/分配账本保留，无新服务。
停在 `+0x286ce8`、字符串构造之前；完整返回尚未验证。两基址全部
八种 warm flag 组合的 16 组原版/现有源码前缀对照、四组新旧 CLI、
四种错误 CLI、13 条指令及 126 项损坏证据拒绝通过。原上限 400000/2/4
保留，未将原生快照用作模型输入。普通六头与完整 signer 仍未闭合。
见[常量证据](../platforms/bytedance/tomato/evidence/vm9_native_171_suffix_constants_20261120.json)。

2026-11-20：suffix 调用准备及独立完整返回对照通过。当前请求原版七条
字节码将 frame+2088 头部和实际 helper/wrapper 准备到 frame+2752 参数块，
停在进入 wrapper 前。旧复制完整指令/代码/分配前缀一致，头部、padding、
TLS/heap/表和计数引用保留，无服务/JNI/SVC 增量，原观察上限 400000/2/4
保留。四组新声明 VM 执行真实 callback，复用现有 suffix owner 完整返回；
四组原版 helper 与其语义 guest/image、输出、分配清理顺序及释放前字节
一致，分配器/SDK/atoi0 为显式 fixture 输入，未采用原生快照，排除 physical
stack/void X0。四组原生、新旧 CLI、四组独立 VM/原版 helper 及 CLI
重放、四种错误 CLI、七条指令、七个 ELF 字及 166 项损坏证据拒绝通过。
当前请求完整 suffix 返回、整请求等价、普通六头和完整 signer 仍未验证。
见[suffix 证据](../platforms/bytedance/tomato/evidence/vm9_native_171_configuration_suffix_call_20261120.json)。

2026-11-20：配置头部准备及原版 56 字节复制通过验收。原版 27 条字节码
构造标量/字符串/seed/输出槽指针及 mode0 头部，保留最后四字节 padding，
经原版 wrapper/import ABI 及已有 memcpy PLT provider 复制到 frame+2088，
返回目标指针。源、目标相邻
八字节、全部允许区间之外的 frame、旧 TLS/hash/clone/表和两个 count1
引用保留；完整旧 setter 指令/代码/分配前缀一致，无新分配或服务/JNI/SVC。
四组原生、四组新 CLI、四组旧 setter CLI、四组独立声明 VM 及 CLI 重放、
四种错误 CLI、13 条指令、27 个复制 ELF 字、一个 frame 分配字、两个重定位及 213 项损坏
证据拒绝通过。独立模型使用新声明页面，未采用当前原生快照，上限 2/4
保留。下一字节码 `+0xfd698`；suffix、普通六头、整请求等价、在线接受和
完整 signer 仍未验证。
见[复制证据](../platforms/bytedance/tomato/evidence/vm9_native_171_configuration_copy56_20261120.json)。

2026-11-20：TLS 读取后的算术与原版写回已验证。原版 16 条字节码的
输入读取、XOR、右旋 60、32 位符号扩展及四字节参数写入通过指令检查；
原版 setter/warm emutls 将实际值写回同一槽，返回已有指针，相邻字节及
旧 hash/clone/表/两个计数 1 引用保留。无分配或服务/JNI/SVC 增量。
独立声明三种 getter 值及不同输入，两基址六组新 VM/真实 callback，
另六组原版 setter 对照和 CLI 重放通过，未使用原生快照，不声称当前
请求数值与模型相等。四组原生、四组新 CLI、四组旧 getter CLI、四种
错误 CLI、17 条指令、16 个 ELF 字、一个重定位及 201 项损坏
证据拒绝通过。完整旧前缀一致，上限 2/4 保留。下一字节码 `+0xfd62c`；
普通六头、整请求数值等价、在线接受及完整 signer 仍未验证。
见[TLS 写回证据](../platforms/bytedance/tomato/evidence/vm9_native_171_configuration_tls_store_20261119.json)。

2026-11-19：暖线程数组中的 TLS 冷变量读取已验证。原版 flags OR256、
旧 hash 参数保留、getter/emutls 实际执行，index 0→5，新增一次 19
字节分配，四字节零值返回及相邻字节保留均通过。独立声明 index 0→8
的 Python VM/真实 callback 与两组原版组件分别验证，未使用原生快照，
不混同当前请求输入。修正旧夹具对 pthread key 状态页的选择，14 组
旧 TLS 控制通过。四组原生、四组新 CLI、四组旧 hash CLI、两组声明
输入原生 TLS 重放、四种错误 CLI、32 条指令、12 个 ELF 字、一个
重定位及 261 项损坏证据拒绝通过。完整旧前缀一致，服务/JNI/
SVC 账本不变，上限 2/4；下一字节码 `+0xfd5ec`。六头、整请求数值
等价、在线接受和完整 signer 仍未验证。
见[TLS 冷变量证据](../platforms/bytedance/tomato/evidence/vm9_native_171_configuration_tls_20261119.json)。

2026-11-19：暖注册表分支与配置 clone 散列已验证。原版 guard bit0=1，
跳过初始化，核对注册表指针读取关系并将 clone 传给 `+0x258be0`。
实际十轮 ELF 表散列及八字节返回值写入通过指令契约检查；clone、表
和两个计数 1 保留。独立新 VM 页面与两组声明输入原生 helper 复用
既有 Python 散列 owner，数值和 guest 字节匹配；其输入/合成表与
当前请求分别独立，未声称当前请求数值与 Python 相同。四组原生、
四组独立 CLI、四组旧清理回归、两组独立 helper 重放、四种错误
CLI、30 条指令、21 个 ELF 字、一个新增重定位及 265 项
损坏证据拒绝通过。完整旧前缀和分配/服务/JNI/SVC 账本保留，上限
2/4 不变。下一字节码 `+0xfd5bc`；配置来源、六头和完整 signer
仍未验证。
见[配置 clone 散列证据](../platforms/bytedance/tomato/evidence/vm9_native_171_configuration_hash64_20261119.json)。

2026-11-19：配置对象保留引用清理已验证。核对 R17/R18 与配置对象
`+160/+168` 字段对应，在暖递归锁内把另一处计数 2 减为 1，仅写
四字节、保留相邻十二字节，正数分支跳过删除。原版通过 frame+1872
提供的 GOT slot 间接取得退出函数，将 scope 读入 R20 后实际解锁，
X0=0；配置对象、指针对、源对象和 clone/payload 保留，两处计数
均为 1。新声明 Python VM/scoped-reference 页面核对选定语义，未
使用原生快照或声称物理栈等价。四组原生、四组独立 CLI、四组旧
清理回归、四种错误 CLI、17 条指令、22 个 ELF 字、两个重定位和
247 项损坏证据拒绝通过。完整旧前缀保留，分配、服务、
JNI/SVC 账本不变，上限 2/4 不变。下一字节码 `+0xfd428`；删除
分支、完整配置来源、六头、在线接受和完整 signer 仍未验证。
见[配置对象保留引用清理证据](../platforms/bytedance/tomato/evidence/vm9_native_171_configuration_owner_cleanup_20261119.json)。

2026-11-19：配置临时引用清理已验证。原版在已有递归锁保护下将临时
引用计数 2 减为 1，仅写四字节，相邻十二字节保留；重读正数后跳过
删除路径，实际退出 scope，锁恢复初始状态、X0=0。clone 对象和
payload 保留，分配/释放、服务、JNI 和 SVC 账本均无增量。完整旧
前缀核对后结束已完成的观察窗口，原版诊断函数继续执行。独立 VM
与 scoped-reference owner 使用新声明页面核对选定语义，不使用原生
快照，不宣称物理栈相同。四组原生、四组独立 CLI、四组旧 clone
回归、四种错误 CLI、17 条指令、25 个 ELF 字、两个重定位及
221 项损坏证据拒绝通过，读取/SVC 上限 2/4 不变。
下一字节码 `+0xfd390`，清理返回尚未消费；删除路径、配置值完整
来源、六头、在线接受和完整 signer 仍未验证。
见[配置临时引用清理证据](../platforms/bytedance/tomato/evidence/vm9_native_171_configuration_cleanup_20261119.json)。

2026-11-19：配置字符串长度复制已验证。原版通过刚复制引用取得源对象，
九条参数字节码准备目标 frame+5016，实际调用 `+0x2483e0`，读取
长度 10，分配 11 字节，复制后补零并返回新 payload；源对象、引用计数、
锁表及目标相邻字节保持原值。独立 Python VM 使用新声明页面，既有
字符串模型使用另外声明的含内部零内容，对照选定复制语义，不把原生
内存或真实业务身份作为模型输入。四组原生、四组独立 CLI、四组旧引用
回归、四种错误 CLI、22 条指令、十个 ELF 字和 181 项损坏
证据拒绝通过。保留完整旧前缀，系统服务/JNI/SVC 账本不变，读取/SVC
上限为 2/4。停止在消费 clone 返回值前。配置值完整来源、NULL 业务
分支、六头、在线接受与完整 signer 仍未验证。
见[配置字符串复制证据](../platforms/bytedance/tomato/evidence/vm9_native_171_configuration_clone_20261119.json)。

2026-11-19：配置内引用复制与锁清理已验证。原版 getter 从接收对象
+24 复制双字引用到 frame+2088，先清零目标，在锁内重新读取源并把
源四字节计数 1 增至 2，相邻字节与源对象保持原值。已有表的空槽新增
一次 48 字节锁对象，返回前解锁；独立 Python VM 和引用作用域模型
从新声明页面对照。四组原生及四组独立 CLI、四组旧退出回归、四种
错误 CLI、25 条指令、九个 ELF 字和 205 项损坏证据拒绝通过。
保留旧指令/代码/分配前缀，服务和 JNI/SVC 账本不变，读取/SVC
限制仍为 2/4。停止在消费 getter 返回值之前。源引用完整构造及业务
身份、真实业务状态、六头输出、在线接受和完整 signer 仍未验证。
见[配置引用复制证据](../platforms/bytedance/tomato/evidence/vm9_native_171_contained_reference_20261119.json)。

2026-11-19：原版配置计数指针的非零分支已继续到四字节计数 1→2，
随后实际退出刚才的诊断作用域，调用匹配 Bionic 的 unlock 并返回零。
24 字节作用域与 2048 字节表保持原值，递归锁释放；独立 Python VM
及 enter/leave 模型使用声明的新输入核对。冷作用域的指令/代码前缀
与全部分配、服务、JNI/SVC 记录保持一致。四组原生及四组独立 CLI、
四组旧冷作用域回归、四种错误 CLI、23 条指令、14 个 ELF 字和
138 项损坏证据拒绝通过。计数地址的历史复用不等于唯一对象来源。
保存的 KMSV NULL 尚未进入业务分支，普通六头与 signer 仍未完成。
见[计数保留与作用域退出证据](../platforms/bytedance/tomato/evidence/vm9_native_171_kmsv_scope_exit_20261119.json)。

2026-11-19：原版 KMSV 缺失结果已保存到 frame+1536，随后从配置对象
的 `+0xa0` 成员取得诊断作用域输入。十一条参数字节码与两基址独立
Python VM 对照一致；原版冷诊断函数、guard、锁表和递归锁与既有
Python 模型核对。只在选定入口启用既有诊断执行选项，新增三次
48/2048/48 字节分配，KMSV 前缀与服务/JNI/SVC 记录保持一致。
四组原生及四组独立 CLI 重放、四组旧 KMSV 回归、四种错误 CLI、
21 条指令绑定、12 个 ELF 字和 150 项损坏证据拒绝通过。
返回值为零，观察在解释器消费它前停止；递归锁仍持有，尚未退出作用域。
完整配置成员构造、真实业务状态、KMSV 值、普通六头与 signer 仍未验证。
见[KMSV 诊断作用域证据](../platforms/bytedance/tomato/evidence/vm9_native_171_kmsv_scope_20261119.json)。

2026-11-19：下一静态名称 `X-BD-KMSV` 的原版解码、独立 guard 获取、
字符串构造、析构登记、发布及缺失键查询已连接。名称来自已绑定 ELF 常量，
实际写入九字节、分配十字节；独立新页面上的既有 Python 模型逐项对照。
原版登记记录唯一出现，两次保护请求绑定到同一页及权限 3/1；当前合成
请求树仅有 `X-TEST: value`，KMSV 查询实际返回 NULL。四组原生及四组
独立公开 CLI 重放、四组旧结果回归、四种错误 CLI、36 条指令、六个
字节码字和 118 项损坏证据拒绝通过。上一结果的指令/代码/分配前缀相同，
新增分配一次十字节、libc SVC 226 两次，读取/main-SVC 限制仍为 2/4。
此检查点没有生成 KMSV 值，没有恢复真实业务状态或完成普通六头与 signer。
见[KMSV 名称查询证据](../platforms/bytedance/tomato/evidence/vm9_native_171_kmsv_lookup_20261119.json)。

2026-11-19：已连接缺失 client-key 查询后的 NULL 落槽与下一静态 guard
预检查。原版保存 NULL 到 frame+1552；紧随其后的分支实际消费另一个
guard 的低位，冷 guard 为零，继续准备其获取调用。函数指针绑定 ELF
相对重定位，停止在下一调用字节码执行前。独立新页面上的既有 Python VM
复现 15 条字节码，未使用原生内存输入。四组原生和四组独立公开 CLI 重放、
四组旧查询入口回归、四种错误 CLI、18 条原生指令、16 个字节码字以及
108 项损坏证据拒绝通过。上一查询证据行完整复现，分配、服务、JNI/SVC
账本均不变，读取/SVC 限制保持 2/4。保存的 NULL 的后续消费、签名值、
真实业务状态、普通六头和完整 signer 仍未验证。
见[client-key 结果续接证据](../platforms/bytedance/tomato/evidence/vm9_native_171_client_key_result_20261119.json)。

2026-11-19：client-key 名称构造后的析构登记、guard 发布与缺失键查询已连接。
原版通过匹配 Bionic 的 `__cxa_atexit` 导出登记名称对象的析构函数，返回
u32 零；对应析构函数、对象和 DSO 三个字实际写入登记页。原版发出两次
精确绑定的内存保护请求后，释放同一个静态 guard，再用名称查询当前合成
请求头树。树中仅有声明的 `X-TEST: value`，实际查询返回 NULL，参数块
其余字节不变。独立 Python 模型使用新页面和相同声明输入，无原生快照。
四组原生、公开 CLI 四组独立重放、四组旧名称入口回归、四种错误 CLI 和
101 项损坏证据检查通过。原名称控制流与分配账本前缀一致，完整分配账本
不变，服务仅增加两次已绑定的 libc SVC 226；handler/main-SVC 上限仍为
2/4。本段没有 client-key 值、真实业务状态、六头输出或完整 signer。
见[client-key 缺失键查询证据](../platforms/bytedance/tomato/evidence/vm9_native_171_client_key_lookup_20261119.json)。

2026-11-19：已连接 `X-BD-CLIENT-KEY` 名称的原版解码、静态 guard 获取和
StringObject 构造。原版从 `+0xf2724` / `+0xf27c0` 解码到 `+0x3e0f14`，
实际写入 15 个字节，结尾零保留自初始零页面；独立 ELF 解码结果一致。
外层 `+0xfd064` 从 R29+1048 读取 guard 地址到 R17。原版 guard 获取
返回 1，包装器将 u32 结果写到参数块 +16，其他 20 字节不变；随后结果
与零不相等，进入名称初始化。原版构造静态对象 `+0x3e0c98`，分配 16
字节，capacity=16、length=15，完整数据为名称加结束零，实际返回到
`+0x16aa4c`。guard 此时仍在初始化中，尚未释放。
既有 Python guard、mutex、字符串模型在独立新页面上对照相同声明输入；
未使用原生内存作为模型输入。四组原生及公开 CLI 四组独立重放一致，八组
旧原生输出、四种错误 CLI 调用、20 条新增指令、四条字节码和 127 项损坏
证据拒绝通过。上个检查点的完整控制流和分配账本前缀一致；新增段仅增加
一次 16 字节分配，系统服务、JNI、libc SVC 保持相同，读取/SVC 限制仍为
2/4。此次证明的是请求头名称；签名值、键值插入、普通六头、整请求等价、
在线接受及完整 signer 均未验证。
见[client-key 名称初始化证据](../platforms/bytedance/tomato/evidence/vm9_native_171_client_key_name_20261119.json)。

2026-11-19：缓存缺失后的第二次 handler 读取及零值相等分支已连接。
独立读取配置仅允许 `+0x16f96c` 在外层 `+0xfcd04` 读取构造 handler
的 +8，大小 8 字节、目的虚拟寄存器 R2、构造值 0；最多两次 handler
读取，旧配置仍只允许首次 +0x50 读取。原版 `+0x15de64` 的构造写入已
观察并绑定，随后实际 LDR 和虚拟寄存器写回得到 R2=0。外层 `+0xfcd08`
实际比较 R2 与 R0（均为零），取相等分支，位移 214 个字；原版将下一
字节码游标写为 `+0xfd064`。观察器停在 `+0x16ee38` 执行前，下一条
字节码已取指，但其 handler 尚未执行；没有 callback 或普通包装器 RET。
既有 `vm_full.VM` 使用声明的字节码、全新合成 handler 和寄存器执行两条
指令，两基址与该投影一致；没有使用原生内存作为模型输入。
四组原生及四组独立公开 CLI 重放一致；八组旧原生输出、四项实际旧配置
拒绝、四项无效读取配置、四种错误 CLI 调用、13 条新增指令与三条字节码
绑定、110 项损坏证据拒绝通过。新增段的完整系统服务、JNI、libc SVC、
分配计数及分配账本均与上个检查点相同，guard=1、errno=2，handler、
空状态根、64 字节空容器及源目录字符串不变。真实业务状态恢复、真实
JVM、普通六头、整请求等价、在线接受和完整 signer 仍未验证。
见[NULL payload 分支证据](../platforms/bytedance/tomato/evidence/vm9_native_171_null_payload_20261118.json)。

2026-11-18：缓存文件检查的 ENOENT 返回与空状态初始化已闭合到下一次
handler 读取前。独立配置仅增加生成文件路径的一次 faccessat，四次主镜像
SVC 均按顺序、调用点、外层字节码、路径和参数绑定；新增调用还核对 LR。
既有离线服务返回 -2，原版将 errno 从 17 改为 2，返回 -1，再生成 false；
包装器实际把 0 写入参数块 +16 字节，其他 31 字节保持原值。原版随后创建
64 字节空容器（+0x18 类型字为 64，其余字节为零），经结果块发布并设为
状态根，状态初始化函数返回到 `+0x26a498`。独立页面上的既有 Python
StateCallbacks 对照 false、errno、单字节写回及完整空容器内容；未使用
原生内存作为模型输入，也未声称完整状态 VM 或物理栈等价。
观察器在外层 `+0xfcd04` 对应的 `+0x16f96c` 执行前停止；下一次读取指向
handler +8、目的虚拟寄存器 2，该读取尚未执行。两基址、两种 NULL JNI
四组及公开 CLI 四组独立原生重放逐项一致；八组旧原生结果、三项旧配置
拒绝控制、四种错误 CLI 调用、18 条新增指令和一条字节码绑定、125 项损坏
证据拒绝通过。JNI 行保持一致；新增既有服务调用明确限定为 faccessat
一次、futex 两次、内存保护两次和 clock 一次，没有新增 provider。
真实文件状态、业务缓存恢复、真实 JVM、普通六头和完整 signer 仍未验证。
见[文件检查及空状态初始化证据](../platforms/bytedance/tomato/evidence/vm9_native_171_file_check_20261118.json)。

2026-11-18：普通合成 aid 请求的默认缓存文件名链已闭合到文件检查调用前。
原版从 ELF 常量解码 `def`，构造并复制 StringObject，再以 flag=1 调用
SHA-1 helper。40 字节十六进制结果与独立 hashlib 一致，实际结果指针继续
传入 `%s/%s%s`，组合目录、`.msp_` 和摘要。原版保留目录尾斜线，因此
最终路径含双斜线、长 76 字节；格式化结果对象及其 CString 指针均连接到
可读性检查参数，mode=4。目录创建失败后环境 helper 已实际返回；观察器
在 `+0x25de04` 的 BL 执行前停止，尚无第四次主镜像 SVC 或文件检查结果。
两基址、两种 NULL JNI 共四组，以及公开 CLI 四组独立原生重放逐项一致；
23 条新增指令绑定、独立 ELF 默认值解码、101 项损坏证据拒绝、三组旧入口
检查和四种错误 CLI 调用通过。四组完整环境服务计数及 libc SVC 行与旧目录
结果一致，原有三次主镜像 SVC 绑定未变，未新增 provider。仅比较声明默认
值、独立 SHA-1/路径公式和选定原生传递关系，没有以原生内存作为公式输入。
其他身份/路径、文件状态与检查返回、业务状态恢复、真实 JVM、普通六头、
完整请求等价和完整 signer 仍未验证。
见[默认缓存文件名证据](../platforms/bytedance/tomato/evidence/vm9_native_171_cache_path_20261118.json)。

2026-11-18：普通合成 aid 请求已继续经过两次目录查询、一次既有 mkdir 服务和
目录 helper 的原版 RET。新增配置只按顺序允许原有 faccessat 和两次精确绑定的
fstatat；查询路径依次为去掉尾斜线的缓存目录与 `/data`，错误返回均为 -2。
原版实际写 errno=2 并返回 -1；两次 128 字节 stat 缓冲区均保持原值。
mkdir 以 0755 请求 `/data`，既有服务设置 errno=17、返回 32 位 -1；原版
helper 返回 false，调用方仍继续。观察器在 `+0x25ef7c` 前停止，不是请求返回。
现有 Python `ensure_environment_directory` 以独立页面和声明的静态路径运行，
两次查询、mkdir、false、errno=17 及 31 字节临时路径投影与原生一致；未把
原生快照用作模型输入，也未比较完整物理栈或整请求。两个基址、两种 NULL JNI
共四组，30 条指令绑定、四组公开 CLI 重放、八组旧控制整行一致、164 项损坏
证据拒绝、两项原生配置拒绝控制及四种错误 CLI 调用通过。guard 保持 1，
handler 和源字符串不变，没有新增 provider。真实文件状态、目录创建成功、
业务状态恢复、真实 JVM、普通六头和完整 signer 仍未验证。
见[目录错误路径与 Python 局部对照证据](../platforms/bytedance/tomato/evidence/vm9_native_171_directory_20261118.json)。

2026-11-18：新增独立的合成 `aid=1` / 缓存缺失配置。两基址、两种 NULL JNI
共四组均由原版搜索取得 aid，局部长度变为 1，`+0xfc240` 走向 `+0xfc244`，
停止前没有触发首次 `-8` 分支或诊断格式化。只允许原版 `+0x271dbc` 在
`+0xfca40` 执行一次、路径和参数精确匹配的 `faccessat(48)`；旧服务返回
`-2`，原版代码实际写入 errno=2、返回 -1，readability helper 返回 false，
调用方进入目录处理分支。观察器在 `+0x25ef6c` 前停止，没有 callback/普通
包装器返回。guard 保持 1，128 字节 handler 不变；复用旧服务，额外调用
一次文件检查和两次时钟。24 条指令、1 个新增字节码字绑定，四组公开 CLI
独立重放、八组旧控制逐项复现、177 项损坏证据拒绝、四种错误 CLI 调用及
一次默认配置主镜像 SVC 拒绝控制通过。默认 libc-only 边界仍有效。
缓存缺失是离线服务设定，真实 Android 缓存、后续目录处理、业务状态、真实
JVM、普通六头、整请求差分和完整 signer 仍未验证。
见[aid 与缓存错误处理证据](../platforms/bytedance/tomato/evidence/vm9_native_171_aid_cache_20261118.json)。

2026-11-18：普通 `0x171` 的 `-8/-11` 直接分支条件已原生观察。合成 URL 没有
query；原版两次 `&aid=`/`aid=` 搜索的源串为空，均返回未找到。局部字符串
长度为 0，使 `+0xfc240` 跳到实际 `-8` 起点 `+0xfc5cc/0x7f01fafb`，将
R0-8 写入 R21，随后跳回 `+0xfc258`。
后续读取 `image+0x3d1558` 的低字节 1，掩码后为 1，`+0xfee14` 跳到
`+0xfef5c`，继而在既有位置写入 `-11`。两处实际存储完成、三处比较和跳转
目标均核对。四组控制的上游整行输出保持一致；13 条指令、11 个字节码字、
独立字段解码、四组公开 CLI 原生重放、117 项损坏证据拒绝及四种错误 CLI
调用通过。输入、guard 和旧 provider 保持原值，仍只有单个诊断头，没有
Android 操作或生产 signer 修改。完整缺头原因、真实业务状态、真实 JVM、
整请求差分、普通六头和完整 signer 仍未验证。
见[诊断分支输入证据](../platforms/bytedance/tomato/evidence/vm9_native_171_diagnostic_gates_20261118.json)。

2026-11-18：同一 CPU 上原版构造出的普通 `0x171` 路径，已从成员读取继续到
callback 返回、输出序列化和普通包装器 RET；扩展观察器没有改写停止 PC。
四组、两个基址的合成 NULL JNI 控制各观察 357865/357898 条 continuation
指令（含 provider 边界）。同一 `X-Neptune` 先插入 `-8`，后插入 `-11`；
原版容器保留第一次 key、替换 value，并释放重复 key/旧 value。最终 `-11`
在 `+0xfef94/0x7ea0f97b` 从源 R0=0 形成。四个丢弃分配在 callback 返回前
释放，十个最终树分配在 RET 前释放；生命周期按 allocation epoch 核对。
25 字节序列化与最终单节点树一致，原生返回指针一致，返回缓冲区仍存活。
14 条指令、8 个字节码字绑定，213 项损坏证据拒绝、四组公开 CLI 原生重放及
四种实际错误 CLI 调用通过；旧默认四组重放和 63 项损坏证据检查仍通过。
沿用旧 OS/JNI/Bionic、虚拟线程和诊断 helper 服务，没有新增 provider 或
Android 操作。诊断头不等于签名成功，也未解释六头缺失的完整原因；真实 JVM、
完整 service/context、整请求差分、普通六头和完整 signer 仍未验证。
见[诊断返回与清理证据](../platforms/bytedance/tomato/evidence/vm9_native_171_output_20261118.json)。

2026-11-18：原版 outer 构造已在同一 CPU 上继续经过普通 `0x171` VM 的栈
检查器，首次读取构造出的 handler 的 `+0x50` 成员并写入 R2。四组控制覆盖
两个基址及显式 NULL class / NULL static ID 输入；复用既有 JNI Services，
原版 evaluator 返回 0。读取位于 `+0xfae4c/0x10820418` 和原生 `+0x16f96c`，
成员引用计数保持 2，128 字节 handler 不变。185881/185914 个指令观察点
包括 provider 边界；既有 libc 系统调用被显式记录。9 条指令、1 个字节码字
绑定及 63 项损坏证据拒绝通过。观察器在 `+0x16f978` 停止并设置结束哨兵，
没有发生 callback 返回；现有 outer continuation 最终检查通过。合成 JNI
场景、旧 OS/诊断服务和匹配 Bionic 的限制均保留。真实 JVM、完整 service
语义、packed context 首次读取、序列化/成功清理、六头和完整 signer 仍未
验证；生产 signer 和 Android 状态未修改。
见[context 成员读取证据](../platforms/bytedance/tomato/evidence/vm9_native_171_context_load_20261118.json)。

2026-11-18：既有原版 outer 构造输出已在同一 CPU 上接到普通 `0x171` 回调选择，
停在 `+0x2830c4` 首指令之前。四组控制覆盖两个基址和 absent/sdk_30 属性；
空普通缓存由原版 getter/引用复制填入同一 root，共享计数 1→2，guard 随后释放。
选择的 context 是该次构造的 service_refs handler，四个引用成员有效且 128 字节
摘要保持不变；URL/头树计数均为 3。continuation 未预置对象或缓存。
8 条指令绑定、42 项损坏证据拒绝及双 ELF CLI 重放受到新验证器约束。
上游仅增加显式私有 runner，默认执行和最终返回检查保留。本批继承旧 outer 的
OS/JNI、虚拟线程及诊断 helper 服务，不能与无内部 helper 替换的 tag-only
模式读取控制混同。普通 callback/请求 VM、context 消费、业务语义、六头与
完整 signer 仍未验证，没有 Android 操作。
见[构造图交接证据](../platforms/bytedance/tomato/evidence/vm9_native_171_constructed_graph_20261118.json)。

2026-11-18：普通 `0x171` 路径已进入请求字节码，并闭合首次模式读取：
`+0xf7e08/0x03024001` 解码为 R1 = s32[R4+24]，原版 `+0x170308`
读取打包块 `+0x18` 的 4 字节，`+0x17030c` 写入 R1=`0x171`，在下一次
字节码获取前停止。四组、两个基址控制各执行 34029 条 VM 入口后原版指令，
保留 443 次 cursor 状态记录和轨迹/代码摘要；非零 mode padding 未混入读取。
5 条指令、1 个字节码字及 50 项损坏证据拒绝通过，公开 CLI 支持双 ELF 重放。
没有增加 OS/JNI provider，生产 signer 未修改。context 槽和两个 tag-only
对象区域均受读取检查保护，尚未被读取；真实业务参数、完整 context、callback
返回/成功清理、六头与完整 signer 仍未验证。私有的更长探索停在运行时初始化
`pthread_create`，该边界尚未闭合，不计作通过结果。
见[首次模式读取证据](../platforms/bytedance/tomato/evidence/vm9_native_171_mode_read_20261118.json)。

2026-11-18：普通 `0x171` 路径已在四组合成控制上继续执行通用 VM 初始化的
115 条连续原版指令，停在 `+0x1684f0` 之前。两个基址、registry/fallback、空
context 和已有 reader 状态下，32 个虚拟寄存器槽及 PC 槽均匹配现有模型，
对应前缀/分配/锁摘要保持一致。新增代码段绑定和 34 项损坏证据拒绝通过，公开
CLI 支持固定双 ELF 重放。显式观察 harness 只延长测试停止位置，上游默认
控制保持原边界；生产 signer 未修改。模型输入仍为局部原版 callback 状态，
请求字节码、完整 context、返回/成功清理、真实六头和完整 signer 仍未验证。
见[通用 VM 初始化证据](../platforms/bytedance/tomato/evidence/vm9_native_171_vm_prelude_20261118.json)。

2026-11-18：普通包装器经原版输入转换、`0x171` child 分发与 `+0x2830c4`
包装器，已在 12 组合成控制上到达 VM `+0x168324` 首条指令之前。
registry/fallback、空目标跳过、空 context 与已有 reader 路径均保留正确 context、
模式及引用计数。包装器定义的打包/保存区域与五个 VM 参数寄存器匹配既有 Python
caller；模式槽高 32 位保留预置字节。context 在打包块 `+0x20`，不能与 VM
直接 `x3=image+0x35e690` 混用。新增 28 条指令、3 段代码、1 个 handler 虚表
重定位绑定和 54 项损坏证据拒绝通过；公开 CLI 已逐项重建 12 组冻结结果。
上游 fixture 仅提取共享构造。全部对象/输入仍是合成控制，wrapper 比较以已观察的
局部边界状态为模型输入；未执行 VM prelude/字节码、callback 返回及成功清理。
没有 Android 操作或新增 hook；真实六头、整请求差分和完整 signer 仍未完成。
见[VM 入口交接证据](../platforms/bytedance/tomato/evidence/vm9_native_171_vm_handoff_20261118.json)。

2026-11-18：普通包装器 `+0x27ed14` 的 32 组原版代码回放，经 `+0x27f84c` 构造
URL/头树，再以 `0x171` 经 child 虚调用到达 `+0x27dd04` 入口。19 组在该入口
之前停下，13 组返回零且临时分配全释放；URL/树引用计数为 2，输出槽为 FP-0x48，
没有假定其初始内容。CRLF 交替键值、尾分隔符、奇偶片段、空键值、重复键、大小写、
空格、二进制字节及 NUL 边界已验证；单行冒号格式不自动拆成键值。
21 条指令、3 段代码、1 段数据、11 个导入、1 个重定位及 91 项损坏证据拒绝通过。
公开 CLI 可用固定 Metasec/Bionic 重新回放全部冻结结果。合成 warm root/child、
TLS 和诊断状态；匹配 Bionic 执行无竞争 mutex/比较，内存服务使用显式 provider。
没有 Android 实验，没有内部 helper stub；child/VM、成功返回清理、整请求差分、
真实业务执行、六头与完整 signer 仍未验证，`0x171` 仍不能替代成 Java 的 `0x138`。
见[原生输入转换证据](../platforms/bytedance/tomato/evidence/vm9_native_171_inputs_20261118.json)。

2026-11-18：已将实际注册入口 `libmetasec_ml.so+0x27d288` 的原版代码接到现有
`+0x271998` 适配器。受测 `ws` 前缀（忽略 ASCII 大小写）构造第二输入 +
`\r\nURL\r\n` + 第一输入的文本，以单参数块到达 `+0x27ecbc`；其余受测输入以
原始两输入字到达 `+0x27ed14`。原版字符串解码得到 `5256` 并还原两个目标。
70 组隔离仿真逐项匹配查询串查表校验、context/TLS 更新、参数块及现有 Python
适配器的保留帧和寄存器；52 条指令、16 段代码、3 段数据、3 个导入和 1 个重定位已绑定，
87 项损坏证据拒绝检查通过，公开 CLI 可用原版 ELF 重新回放。
对象、TLS、输入及三个 libc provider 均为合成控制；回调函数体和前缀分支后续未执行，
没有 Android 实验。包装器到 `+0x27ed9c`/`+0x27f84c` 的调用仅静态绑定。
真实业务执行、六头及完整 signer 仍未验证。
下游静态连接显示 `+0x27f84c` 使用外层 singleton 的 child `+0x18` 和虚表 `+0x20`，
传入 `0x171`；若符合既有构造图类型，该槽重定位到 `+0x27dd04`。实际对象/调用尚未
观察。Java facade 模型的模式为 `0x138`，不能据共享 dispatcher 假定两种模式等价。
见[注册入口交接证据](../platforms/bytedance/tomato/evidence/vm9_registered_security_handoff_20261118.json)。

2026-11-18：原版 Cronet 派发在请求标志为零时优先选择非空原生回调，槽为空才进入
JNI 桥；请求 `+0x530` delegate 字段的构造写入与转发读取已静态绑定。两个独立只读
窗口共 4 次确认原生槽指向 `libmetasec_ml.so+0x27d288`，其中两次入口前 64 字节与
原版 APK 完全一致。身份/正/null/不可读控制、8 个 Cronet 代码窗口绑定、源码重建、
完整清理及各窗口进程存活检查通过；没有 hook、签名调用、注册或页面操作。
32 组原版派发块隔离仿真、45 条指令、5 段代码摘要、2 个重定位及 57 项损坏证据
拒绝检查通过，原生回调/JNI 执行数零。实际请求标志、分支执行、六头及完整 signer
仍未验证；下一步优先追踪已注册的原生入口。
见[原生安全派发证据](../platforms/bytedance/tomato/evidence/vm9_cronet_native_security_selector_20261118.json)。

2026-11-18：原版 `+0x389368 -> +0x38ed48` 的直接尾调用将入口 x2 经 x5 传递，
条件虚表路径选中已知尾包装器时转为安全桥 x4；绑定布局/trampoline 仅静态定位。
24 组合成对象仿真执行 7 段原版代码，每组走三个辅助函数的受控路径；12 组转向另一
分支，4 组停在初始化调用前，8 组到达安全桥，范围外调用执行数零。轨迹逐项重建，
39 条指令、7 段代码摘要、2 个重定位及 44 项损坏证据拒绝检查通过。
实际 caller 类型、虚表身份、业务参数值及六头/signer 仍未验证；没有新增 Android 实验。
见[条件候选路径证据](../platforms/bytedance/tomato/evidence/vm9_cronet_candidate_security_route_20261118.json)。

2026-11-18：原版请求级安全桥先检查第五参数 x4，空值在进入 JNI 前直接返回。
静态尾包装器经 owner `+8` 与 delegate `+0x28` 槽转发，保留 x1..x4；owner 表
`+0x38` 槽的重定位绑定成立，但其业务执行未观察。17 条指令、3 个相对重定位、
原版 APK/ELF 字节、12 组原版前缀隔离仿真逐项重建及 29 项损坏证据拒绝检查通过。
3 个空值返回，9 个非空停在首外部调用前，外部调用执行数零；没有 Android 实验。
Ghidra 六函数批次超时，3 份部分结果不计完整成功，分析进程已清理并复核。
真实业务 x4、未触发原因、初始 110 根因与完整六头/signer 仍未验证。
见[安全桥条件证据](../platforms/bytedance/tomato/evidence/vm9_cronet_security_bridge_guard_20261118.json)。

2026-11-18：确认应用 provider 继承 `AbsCronetDependAdapter` 的安全方法，经
`NetworkParams.tryAddSecurityFactor` 转调静态回调字段；父类及 NetworkParams 的
DEX 与原版相同，应用类所在的整份 DEX 则不同。独立 3 秒只读快照确认下游已注册
`ms.bd.c.r4`，身份/类型、正/null 控制、源码绑定、完整清理和进程存活检查通过。
该快照不连接此前业务响应，也不证明回调执行；普通 Cronet 六头与 signer 仍未闭合。
见[下游回调证据](../platforms/bytedance/tomato/evidence/vm9_cronet_downstream_callback_20261118.json)。

2026-11-18：后续同响应 Java 窗口确认现有 manager 单例、接口 provider 和反射
adapter 均存在，当前 false 优化标志选中反射路径；所选对象类型可解析返回 Map 的
公开安全方法。仅直接读字段，没有调用单例 accessor、注册或签名方法。
45 秒、710 行、65 次创建/启动，164 项损坏记录拒绝、原版 DEX 绑定、源码与完整
清理通过；同一正文 110 链保持，安全阶段计数仍为零。采样后为第三本书封面。
结论限于响应时的注册快照，六头与完整 signer 仍未完成。见
[manager 快照证据](../platforms/bytedance/tomato/evidence/vm9_cronet_manager_registration_20261118.json)。

2026-11-18：稳定 JNI 入口确认实际 delegate 的函数表，读取／安全槽分别指向
`+0x201f30`／`+0x202698`，owner 和 Java receiver 身份关联成立。45 秒、683 行、
62 次创建/启动，13 条原版指令、4 段运行时代码摘要与 152 项损坏记录拒绝检查通过。
恢复后的独立 Java 窗口确认同一响应请求的 `context.E` 为 `org.chromium.c`，原版／
测试包相同的 `classes17.dex` 显示它直接转调安全 manager；45 秒、708 行、65 次
创建/启动，133 项拒绝检查通过。两窗口分别保留正文 110 身份链并完整清理，不能跨
进程关联对象；安全回调计数仍为零。异常与无目标响应窗口排除，signal 11 原因未知，
数据保留、恢复健康检查通过。下一步定位安全派发条件和内部 provider 注册；六头和
完整 signer 仍未完成。见[派发／provider 证据](../platforms/bytedance/tomato/evidence/vm9_cronet_dispatch_provider_20261118.json)。

2026-11-18：继续在稳定 JNI 入口只读观察，保存返回值经低 48 位屏蔽后得到 8 个可执行
模块候选，前一条原版 ELF 指令均为调用；首个对应此前定位的回调 helper 调用点。
45 秒、701 行、64 次创建/启动，135 项损坏捕获拒绝、源码绑定与完整清理通过。
静态定位一个 `.data.rel.ro` 相对重定位引用，未证明实时虚表；地址屏蔽也不验证 PAC
或完整栈。采样后为推荐首页，六头及完整 signer 仍未闭合。见
[返回地址候选证据](../platforms/bytedance/tomato/evidence/vm9_cronet_saved_return_candidates_20261118.json)。

2026-11-18：两次完整窗口连接了实际 `CallVoidMethodV` receiver 与既有正文 110
身份链，通用 helper 返回位置为 `libsscronet.so+0x1f009c`。两次各 45 秒，602／740
行、54／68 次创建/启动，123 项损坏捕获拒绝、源码绑定及完整清理通过。
独立只读窗口定位方法缓存槽 `+0x5ef8a0`；候选回调函数仅静态定位，深入的清理超时和
signal 11 窗口均排除。恢复后身份、原始指令与正常卸载/detach 已复核，应用数据保留。
最早 native 生产、拒绝根因、六头和 signer 仍未闭合。见
[JNI/native 边界证据](../platforms/bytedance/tomato/evidence/vm9_cronet_native_boundary_20261118.json)。

2026-11-18：后续窗口把同一个具体响应对象连接到读取完成 buffer 与 adapter，
原版 DEX 语义和 true/false 对照确认 `k()` 为 `wasCached`，本次值为 false。
HTTP 200、HTTPS，同一 buffer/流/RPC/Gson/正文链仍为 110；截图仍显示不安全版本。
45 秒、1,382 行、132 次创建/启动，109 项损坏捕获拒绝检查及完整清理通过。
该标志不能排除更早缓存或 native 拦截，也不证明服务端根因；六头和 signer 仍未闭合。
见[响应元数据证据](../platforms/bytedance/tomato/evidence/vm9_cronet_response_metadata_20261118.json)。

2026-11-18：在原始 Cronet `onReadCompleted` 执行前，其 ByteBuffer 副本已有 110，
随后实际流返回的完整数据块与副本逐字节一致，并连接到既有 RPC/Gson/正文对象链。
request、connection、buffer 和 adapter 身份关联跨线程成立，HTTP 状态为 200。
45 秒、612 行、55 次创建/启动；源码绑定、90 项损坏捕获拒绝与完整清理通过。
采样后截图为推荐首页，不新增拒绝 UI 声明。更早 native/缓存/传输来源仍待定位，
六头、完整 signer 和线上验签未闭合。见
[缓冲区来源证据](../platforms/bytedance/tomato/evidence/vm9_cronet_read_buffer_provenance_20261118.json)。

2026-11-17：两次被动窗口连接了实际 Cronet `inputStream`、StreamParser、
`m90.b`、RPC 包装流、`c.m`、Gson 和正文 F0。parser 返回同一流，流与包装对象
身份链成立；转换后的 110 JSON 与 Gson 输入逐字符一致，解码结果仍是同一正文对象。
两次各 45 秒，46／76 次 Cronet 创建和启动，完整清理；源码绑定及 65 项损坏捕获
拒绝检查通过。没有额外消费业务流或公开正文。原始 HTTP 字节、最早响应生产点和
初始拒绝根因仍未证明，六头、整请求差分、完整 signer 与线上验签仍未闭合。
见[响应流证据](../platforms/bytedance/tomato/evidence/vm9_reader_stream_provenance_20261117.json)。

2026-11-17：被动观察到目标 FullResponse 的 JSON 在原始 Gson 反序列化前已带 `code=110`，
解码结果及 F0 输入保持 110，并用 Android IdentityHashMap 的正反控制连接到同一 Java 对象。
45 秒窗口完成，62 次 Cronet 创建/启动，操作前核对前台包，脚本/session 清理完成。
该结果把拒绝定位到 JSON 解码前；更早响应流、拦截器、原始 HTTP 响应及最初拒绝根因未证明，
正文对象身份不能外推为六头签名回调身份。见
[JSON 来源证据](../platforms/bytedance/tomato/evidence/vm9_reader_json_provenance_20261117.json)。

2026-11-17：新增可复用的被动 reader 观察模式，实际 CLI 在云手机完成 45 秒窗口：
69 次 Cronet 创建/启动；缓存未命中后 `F0` 收到响应码 110，同线程 `y0` 前后
缓存由未命中变为命中，随后查询命中。字段反射修复了同名方法可能遮蔽字段时的漏记，
host 回归及实际窗口通过，卸载/detach 完成。该结果定位本地二次拒绝缓存，尚不证明
最初 110 的网络来源、根因或跨调用对象身份；六头、完整 signer 与线上验签仍未闭合。
见[脱敏证据](../platforms/bytedance/tomato/evidence/vm9_reader_response_cache_20261117.json)。

2026-11-17：当前隧道已恢复云手机 ADB，确认 Android 13/arm64、原版番茄
7.2.5.32 的 APK 摘要与既有记录一致，并成功启动。现有 `27042` 属于其他应用的
16.7.19 Gadget，已通过实际 Java 包名/UID 核对并完成脚本卸载和 detach；临时
forward 已移除。该连接不是番茄捕获入口。原版未开放调试/备份且设备无可用 root，
番茄测试包需独立端口及明确卸载的数据影响；本轮尚未替换应用，所有完整链声明仍未闭合。

2026-11-17：新增有完整操作超时的 Cronet 分层捕获入口，观察客户端选择、请求创建及
安全回调。实际旧 Frida 端点在枚举阶段按 5 秒限时取消，退出码 1，未安装 hook，
清理完成。6 类 host 生命周期、实际 Cancellable 取消、JavaScript 行为/脱敏、完整
bridge 语法、6 项非法 CLI 参数、输出文件保护及既有 capture lifecycle 回归通过。
本轮复查时 ADB 设备与 forward 列表均为空，本机旧 Frida 端口无监听；新探针的 Android
hook 安装和业务窗口仍未验证，普通 Cronet 六头、独立 signer、整请求差分及线上验签
保持未闭合。详见 [捕获入口](../platforms/bytedance/tomato/python/capture_vm9_cronet_route_android_20261117.py)
及 [host 校验器](../platforms/bytedance/tomato/python/verify_vm9_cronet_route_capture_20261117.py)。

2026-11-04：单次固定合成 JNI 初始化样本把三个四字节 JSON parser 读段接到各自
4/4 个先前写事件，写入地址和时序相符；源操作数不匹配，寄存器组无连续四字节
来源，native copy/clone 入口和 JNI string provider 返回均未观察到，来源账本仍为
`copy_chain=none`。更正 probe12/13 的旧计数：165/263 是 `+0x2482cc` 填充调用，
返回 `+0x2482d0`；`+0x248254`/`+0x248430` 的 copy/clone 入口计数为零。签名调用
正常退出，结果长度 10。该结论限于合成样本，不证明原始 Android provider、完整
signer 或 Cronet 六头链。未保留原始指针、操作数或明文。见
[证据](../platforms/bytedance/tomato/evidence/vm9_framesign_copy_writer_join_20261104.json)
和[校验器](../platforms/bytedance/tomato/python/verify_vm9_framesign_copy_writer_join_20261104.py)。

2026-11-04：**Sample verified**，两轮独立新 rootfs、8 次固定输入调用中，Python
从当前探针使用的合成 JNI 初始化 JSON 第 0 项生成四字节摘要字、第 3 项生成
368 字节编码配置；两份捕获值只用于比较，生成配置 8 次均与原生输入相等，且
完整旧有摘要、解密、RC4、材料、原生密文与关系账本保持。新校验器验证 8 项关系；
37 项错误证据、6 项畸形日志和畸形 CLI 被拒绝。JNI provider 对象到真实 Android
输入内存的指针/返回关系仍未接通；本结果不外推至其他应用 ID、配置值或长度。
查询键、归约叶字节、Android allocator/singleton 等价、完整 signer 和普通
Cronet 六头线上验签仍未验证。未公开初始化配置、操作数、密钥/IV、明文、指针
或操作数摘要。见[证据](../platforms/bytedance/tomato/evidence/vm9_framesign_configuration_initializer_fields_20261104.json)
和[校验器](../platforms/bytedance/tomato/python/verify_vm9_framesign_configuration_initializer_fields_20261104.py)。

2026-11-04：**Sample verified**，Python 从初始化 JSON 的第 0 项（应用 ID）实际
生成四字节共享字，捕获摘要输入及共享字仅作比较。未过滤的观察器确认实际 VM
目标是 descriptor wrapper `+0x17d2e0`，接到 C 字符串构造器 `+0x248344`；
对象和源指针、包含终止零的五字节复制、四次 JSON 解析器字节读取均通过实际
writer 身份、快照和时间顺序连接。字段相等尚未证明原始 JNI provider 输入
内存归属。两轮全新 rootfs、8 次调用保留全部旧有生成链和最终原生密文对照；
200 项新关系、18 条 ELF 指令、固定 libc 工件及真实 CLI 通过；59 项错误证据、
6 项畸形日志、畸形 CLI 和 15 项非法私有桥输入被拒绝。其他应用 ID/长度、
编码配置更早来源、剩余输入、Android 等价、完整 signer 与六头线上验签仍开放。
未公开初始化内容、操作数、材料、指针或操作数摘要。见
[证据](../platforms/bytedance/tomato/evidence/vm9_framesign_configuration_initializer_word_20261104.json)和
[校验器](../platforms/bytedance/tomato/python/verify_vm9_framesign_configuration_initializer_word_20261104.py)。

2026-11-04：**Sample verified**，两轮全新 rootfs、8 次调用将共享四字节值追到
初始化 tag `0x4000001` 的实际写入；低四字节操作数与三处摘要消费者快照一致。
通过 `+0x24841c` header store、逐字节 writer 身份、源快照和时间顺序接通四字节
clone 来源，其 libc writer 返回 `+0x248434`；更早源 writer 返回 VM 调用位置
`+0x16aa4c`，该次调用的实际目标、复制参数和源值生成仍未恢复。旧的缺失 writer
观察保留其原业务调用窗口范围，不代表初始化阶段没有写入。96 项新关系、5 条
ELF 指令、完整旧有对照和真实 CLI 通过；120 项错误证据、6 项畸形日志及畸形 CLI
被拒绝。已有 Python 私有桥逐字节不变。完整 signer、Android/其他输入等价及
普通 Cronet 六头线上验签仍未验证，未公开操作数、指针或操作数摘要。见
[证据](../platforms/bytedance/tomato/evidence/vm9_framesign_configuration_setup_word_20261104.json)和
[校验器](../platforms/bytedance/tomato/python/verify_vm9_framesign_configuration_setup_word_20261104.py)。

2026-11-04：**Sample verified**，两轮全新 rootfs、8 次调用通过实际 LOAD32、
标量写入及复制的逐字节 writer 身份、快照和时间顺序，将 MD5 中间段及 SHA-1
首末段接到解码/解密前缀；MD5 中间段经过更早 BCP `+0x9aabc` 标量写入和
`+0x9aab8` LOAD32。共享四字节片段来自同一可读写、不可执行映射地址，位于
所观察原生栈和当前 VM 寄存器区之外，但其初始化、生命周期和分配归属仍未证明。
232 项新关系、8 条 ELF 指令、完整旧有对照和真实 CLI 通过；244 项错误证据、
6 项畸形日志及畸形 CLI 被拒绝。既有 Python 私有桥逐字节不变，完整配置生成链
保持。完整 signer、Android/其他输入等价及普通 Cronet 六头线上验签仍未验证，
未公开操作数、指针或操作数摘要。见
[证据](../platforms/bytedance/tomato/evidence/vm9_framesign_configuration_prefix_sources_20261104.json)和
[校验器](../platforms/bytedance/tomato/python/verify_vm9_framesign_configuration_prefix_sources_20261104.py)。

2026-11-04：**Sample verified**，两轮全新 rootfs、8 次调用将配置链收敛到编码
配置、一个四字节观察值及原有归约/查询输入。令 `D` 为 Python 解码结果前四字节、
`W` 为观察值、`P` 为生成明文前四字节，实际构造 MD5 输入 `W || D || W` 和 SHA-1
输入 `P || W || D`；生成密钥、解码结果 `[4:276]` 和明文 `[4:267]` 实际驱动解密、
RC4、Protobuf、选择与 AES 材料链，全部原生比较及完整旧有对照保持。除 `W` 片段
外，捕获摘要输入、配置密文和密钥仅作比较。每个输入环节的独立中间探针均保留。
MD5 中间段追到 VM 标量写入 `+0x17208c` / BCP `+0x9ab2c`，值相等不证明直接
decoder 地址来源或共同原生生命周期。176 项新增关系、7 条 ELF 指令及真实 CLI
通过；183 项错误证据、4 项畸形日志、畸形 CLI 和 17 项非法私有桥输入被拒绝。
共享四字节值和编码配置的更早来源仍开放。完整 signer、Android/其他输入
等价及普通 Cronet 六头线上验签仍未验证，未公开操作数、材料、指针或操作数摘要。
见[证据](../platforms/bytedance/tomato/evidence/vm9_framesign_configuration_operands_20261104.json)和
[校验器](../platforms/bytedance/tomato/python/verify_vm9_framesign_configuration_operands_20261104.py)。

2026-11-04：**Sample verified**，配置 AES 密钥推进至实际 12 字节 MD5 输入。
两轮全新 rootfs、8 次调用中，复用已有 digest-reference 模型生成 16 字节原始
MD5 密钥，并实际驱动配置解密、RC4、Protobuf、字段选择和 AES 材料链；捕获密钥
仅作比较。原生 MD5 返回值与解密入口的数据指针、写入事件身份、快照及时间顺序
均匹配。MD5 与 SHA-1 输入三个对应四字节分段均不同；改变/反转输入、十六进制
摘要、仅对解码前四字节或 SHA-1 输入求 MD5 的候选均失败。56 项新增关系、12 条
ELF 指令、完整旧有对照及真实 CLI 通过；167 项错误证据、4 项畸形日志、畸形 CLI
和 16 项非法私有桥输入被拒绝。MD5 的 12 字节输入来源仍开放；四字节 memcpy
与八字节 memmove 的 writer 形状不构成更早来源证明。完整 signer、Android 等价
及普通 Cronet 六头线上验签仍未验证。未公开操作数、密钥、明文、指针或操作数摘要。
见[证据](../platforms/bytedance/tomato/evidence/vm9_framesign_configuration_md5_20261104.json)和
[校验器](../platforms/bytedance/tomato/python/verify_vm9_framesign_configuration_md5_20261104.py)。

2026-11-04：**Sample verified**，配置解密推进至实际驱动下游 RC4。两轮全新
rootfs、8 次调用中，复用已有配置 ECB callback 模型，从显式 272 字节密文和
16 字节密钥生成原生 271 字节明文，独立 AES 一致；生成结果的 `[4:267]` 实际
进入 Python RC4，捕获 RC4 输入仅作比较。配置解析、字段选择、AES 材料与原生
密文及完整旧有对照保持。逐字节实际 writer 身份和时间顺序将密文接到早期解码
`[4:276]`，将 RC4 来源接到解密输出；避免用复用地址归因。SHA-1 输入确认是
三段四字节，首末两段分别等于解密和解码前缀；末段仍只追到 VM 标量写入，
中间段来源未闭合。352 项新增关系、23 条 ELF 指令及真实 CLI 验证通过；
233 项错误证据、4 项畸形日志、畸形 CLI 和 12 项非法私有桥输入被拒绝。
配置 AES 密钥与完整 SHA-1 输入仍为观察输入；明确 fixture 不构成 Android
分配器或 singleton 等价，完整 signer 和普通 Cronet 六头线上验签仍未验证。
未公开操作数、密钥、明文、运行时指针或操作数摘要。见
[证据](../platforms/bytedance/tomato/evidence/vm9_framesign_configuration_decrypt_20261104.json)和
[校验器](../platforms/bytedance/tomato/python/verify_vm9_framesign_configuration_decrypt_20261104.py)。

2026-11-03：**Sample verified**，配置 RC4 密钥推进至实际 12 字节 SHA-1 前置数据。
两轮全新 rootfs、8 次调用中，复用已有 Python digest-reference 模型生成的 20 字节
密钥与原生及独立 SHA-1 相等，并实际驱动下游 RC4、配置解析和 AES 材料生成；
捕获密钥仅用于比较。SHA-1 前置数据与归约字节在正序、反序、多重集及 XOR 上
均不相等，直接代换不能生成实际消息。56 项新关系、27 条 ELF 指令及完整旧有
对照通过；126 项错误证据、畸形 CLI、4 项畸形日志及 9 项非法私有桥请求被拒绝。
成功运行是 `run1` 和 `run3`；420 秒超时的 `run2` 被排除，校准 runner 仅将计时器
改为 1200 秒，分别记录两轮 runner 身份与上限。前置数据可见四字节复制加八字节
追加，但更早生成仍未闭合；完整 signer、Android 等价及普通 Cronet 六头线上验签
仍未验证。未公开前置数据、密钥或操作数摘要。见
[证据](../platforms/bytedance/tomato/evidence/vm9_framesign_configuration_key_20261103.json)和
[校验器](../platforms/bytedance/tomato/python/verify_vm9_framesign_configuration_key_20261103.py)。

2026-11-03：**Sample verified**，配置 RC4 到 AES 材料链完成配对验证。两轮全新
rootfs、8 次调用中，已有 Python RC4 使用实际 263 字节输入、20 字节密钥及零 drop，
逐字节匹配原生及独立 ARC4 输出；全部 263 次加载按地址连续递减。12 个观察字节
从实际捕获的零操作数开始异或归约，保留的反序/异或模型生成实际 Protobuf 消息，
再经已有解析、选择和解码模型派生 AES 材料，独立 Java AES 复现原生密文。
48 项新关系、24 条 ELF 指令、152 项前批材料关系及完整旧有对照保持；93 项错误
证据、9 项非法模型输入、实际畸形 CLI 和 3 项畸形日志均被拒绝。正式两轮均在
420 秒有界运行内正常退出；早期 240 秒超时探索未计入证据。RC4 输入/密钥、归约
字节及查询键仍是运行时输入，完整独立 signer、Android 等价和普通 Cronet 六头线上
验签仍未验证。未公开操作数、材料、key/IV 或其摘要。
见[证据](../platforms/bytedance/tomato/evidence/vm9_framesign_configuration_stream_20261103.json)、
[校验器](../platforms/bytedance/tomato/python/verify_vm9_framesign_configuration_stream_20261103.py)
和[模型](../platforms/bytedance/tomato/python/vm9_framesign_configuration.py)。

2026-11-03：**Sample verified**，修正配置比较回归中 `equality_bound` 的过期夹具：
长度上限负例改用不同 payload，另增加两个基址的同对象/共享 payload 原生对照。
170 项差分、5 项回滚检查通过；原有 166 项结果与旧证据逐项一致，模型行为未修改。
见[回归脚本](../platforms/bytedance/tomato/python/verify_vm9_configuration_init.py)。

2026-11-03：**Sample verified**，两轮全新 rootfs 共 8 次调用闭合 FrameSign AES 材料的
配置选择、Base64 解码、substring 拆分和实际加密关系。已有 Python Protobuf 模型
使用 fresh ELF 描述符及实际查询键，从 263 字节消息的两个配置项中选出唯一匹配的
44 字节字段；另一同长度字段不同。已有解码器把自行选择的字段解为 32 字节，
前后各 16 字节对应实际 key/IV，交换角色均失败；独立 Java AES 使用 Python 派生材料
复现全部原生密文。152 项新关系、24 条 ELF 指令和之前完整对照通过；115 项错误证据、
实际畸形 CLI 与 3 项畸形日志被拒绝。更早的 368 字节输入解码为 276 字节，但两条
44 字节字段均不是该结果的直接切片；263 字节消息的 VM 写入位置已观察，上游转换
尚未闭合。旧对象地址上的 C-string 构造记录已经过期，不能据此归因当前 AES 材料。
未公开任何编码/解码材料、key/IV 或其摘要。配置消息及查询键仍为观察输入；
76 字节组件、剩余 seed 操作数、Android 等价、完整 signer 和普通 Cronet 六头线上验签
仍未完成。见[证据](../platforms/bytedance/tomato/evidence/vm9_framesign_aes_material_20261103.json)
及[校验器](../platforms/bytedance/tomato/python/verify_vm9_framesign_aes_material_20261103.py)。

2026-11-03：**Sample verified**，另两轮全新 rootfs、8 次调用把 FrameSign 块密钥
及反馈尾部接到已有 Python ELF 配置构造器。`+0x3dec74` 的 20 字节 BSS 与
fresh ELF 构造结果相等；前 16 字节逐字反转成为 XTEA 密钥，后 4 字节成为反馈
尾部，反馈前半段来自缓冲区指针低四字节。使用独立构造结果实际加密的 Python
桥仍逐字节复现全部 93 字节原生 AES 输入；旧有对照保持，新增 96 项关系，
41 项错误证据、畸形 CLI 和 2 项畸形日志被拒绝。原生配置构造器本次未直接追踪，
块前数据、地址、前缀立即数、AES key/IV、独立 signer 与线上验签仍有边界。
见[证据](../platforms/bytedance/tomato/evidence/vm9_framesign_block_inputs_20261103.json)
及[校验器](../platforms/bytedance/tomato/python/verify_vm9_framesign_block_inputs_20261103.py)。

2026-11-03：**Sample verified**，FrameSign 块阶段已恢复为 32 轮 XTEA-CBC，
数据字大端、密钥字小端；两轮全新 rootfs 共 8 次调用的 88 个块逐字节相等，
四组错误轮数/字节序/反馈候选均不匹配。最终前缀由块密文首字节经 VM 立即数
XOR 得到；后缀是初始反馈缓冲区地址的小端低四字节，亦为初始反馈的前四字节。
显式传入本次观察参数的 Python 模型，经私有内存管道重建全部 93 字节，均与
原生构造和 AES data 相等。此前完整对照保持；292 项关系、29 条 ELF 指令、
63 项错误证据、12 项模型无效输入、两个实际 CLI 负例与 3 项畸形日志通过。
密钥/反馈完整生成、Android、其他输入、独立 signer 和普通 Cronet 六头线上验签
仍未闭合。见[证据](../platforms/bytedance/tomato/evidence/vm9_framesign_block_cipher_20261103.json)、
[校验器](../platforms/bytedance/tomato/python/verify_vm9_framesign_block_cipher_20261103.py)
与[显式参数模型](../platforms/bytedance/tomato/python/vm9_framesign_block_cipher.py)。

2026-11-03：后续 allocator 回调只读追踪修正恢复实验的对象归因。两轮独立运行、
共 8 次调用中，`+0x25438c` 每次返回请求长度 `0x70`、位于 `handle+0x70` 的新
对象；同地址进入 `+0x2550cc` 清理函数。监视区间是新对象的前 16 字节，
不支持此前“manager 持久状态”的假设；恢复写入干扰临时对象，不能闭合动态
签名来源。8 次输出均与原 A-B-A-B 对照相同。原 ELF 的 allocator 参数/返回
路径另核对 7 条指令，最终释放和 manager 完整边界仍未验证。见
[归属证据](../platforms/bytedance/tomato/evidence/vm9_framesign_watched_region_ownership_20261103.json)
和[校验器](../platforms/bytedance/tomato/python/verify_vm9_framesign_watched_region_ownership_20261103.py)。

2026-11-03：FrameSign 状态区边界恢复实验完成同构建配对验证。相同 49 字符输入、
handle2、一轮 setup 和每实例四次调用下，控制组保持既有 A-B-A-B；恢复组出现
有效/空/有效/有效，后两次动态摘要偏离对照。此前四次独立实验复现同一序列。
第二次调用观测到 4 个目标区间写事件、2 次边界恢复，返回时 16 字节与保存值相同；
恢复器没有逐条覆盖 libc 指令，不能宣称完全冻结。`+0x255110` 的零写位于递归
对象清理路径，15 条静态指令通过原 ELF 字节及 PT_LOAD 映射核对；manager 长度、
该区间的对象归属和直接动态来源仍未知。生产 signer 未引入恢复操作。见
[脱敏证据](../platforms/bytedance/tomato/evidence/vm9_framesign_state_boundary_restore_20261103.json)
和[校验器](../platforms/bytedance/tomato/python/verify_vm9_framesign_state_boundary_restore_20261103.py)。
完整 signer、整请求 native/Python 差分和线上验签仍未完成。

2026-10-26：同一 probe 进一步记录 child ABI 与 facade cleanup。两基址的 child
入口均为 `x0=receiver`、`x1/x2=转换后的栈引用`、`x3=0x138`、`x8=栈上的 output
reference`；owning VM 返回后执行 `+0x17baa0/+0x17bac0` facade epilogue，最终到
oracle STOP，仍为 7,751 条 native 指令、5 次真实 memcpy、无 runtime-table 读写和
无 unmapped。target/tree/provider/input 仍是显式 fixture，不能把该返回当作 signer
输出或 normal target 证据。见 [same-CPU facade child evidence](../platforms/bytedance/tomato/evidence/vm9_native_bootstrap_java_facade_child_20261026.json)。

2026-10-26：记录 normal facade fixture 的 receiver/vtable/target 读取 provenance。
未改写 synthetic receiver 虚表的 fresh native facade 在两个 image base 都依次读取
`facade+0x18 → receiver+0 → vtable+0x20`，PC 偏移为 `+0x17b9e4`、`+0x17ba24`、
`+0x17ba38`，随后调用显式 request service；调用期间没有 native 写入这三个 chain
field，它们来自 `facade.fixture` provider。该结果只闭合 fixture-path 的 native
读取链；receiver、vtable、JNI/provider 和 request service 仍是 synthetic，normal
child handoff、whole-request differential、standalone signer 与线上接受保持未验证。
见 [facade target provenance evidence](../platforms/bytedance/tomato/evidence/vm9_java_facade_target_provenance_20261026.json)。

2026-10-26：在同一 fresh native bootstrap CPU 上继续 Java facade 到 owning VM。
两个 image base 均执行 facade `+0x17b8f8`、人工安装的 child `+0x27dd04`、owning
VM `+0x2830c4` 和 VM `+0x168324`。修正为已接受的一节点树布局并复用
bootstrap-owned mapped stack 后，各执行 7,751 条 native 指令并返回 oracle STOP；
callback object 进入真实 `+0x347f60` memcpy PLT 五次，runtime-table canary 无读写、
无 unmapped。receiver/tree、child target、JNI provider 和 URL/header 仍是显式 probe
输入；oracle STOP 与 x0=0 只证明 continuation 返回，因此不计为 normal target、
whole-request differential 或 signer 输出。见 [same-CPU facade child evidence](../platforms/bytedance/tomato/evidence/vm9_native_bootstrap_java_facade_child_20261026.json)。

2026-10-26：人工 facade child continuation 执行到 native return。
在 synthetic receiver 上补齐有限 mutex/tree 字段后，两个基址的注入 `+0x27dd04`
各执行 11,617 条 native 指令，在 `+0x17bac0` 返回 `x0=0`，没有 unmapped
访问。target、输入对象和 provider 均为 verifier fixture；零返回不是 signer 输出，
不计作 normal facade handoff 或 whole-request differential。见
[child continuation evidence](../platforms/bytedance/tomato/evidence/vm9_java_facade_injected_child_continuation_20261026.json)。


2026-10-26：补齐 native facade→child 的人工 target ABI 观察。
独立 fresh ELF probe 在 `+0x17b8f8` 执行期间将 synthetic receiver 的虚表 `+0x20`
改为 `image+0x27dd04`，两个基址均在 child 第一条指令前到达目标；入口寄存器为
`x0` receiver、`x1` URL reference、`x2` header reference、`x3=0x138`、`x8` output
reference，stack delta 为 `0xb0`。child 未执行，故不计作 normal facade handoff、
whole-request differential 或 signer 成功；JNI/allocator/input 仍为显式 fixture。见
[injected child-entry evidence](../platforms/bytedance/tomato/evidence/vm9_java_facade_injected_child_entry_20261026.json)。


2026-10-26：完成 registry guard reset 的独立观察分支。
在两个 fresh native bootstrap 返回后，仅将 `image+0x3d1558` 从 native 写入后的
`01010000…` 清为零，再进入真实 `+0x27dd04`；request 观察到 source low bit 为 0，
但仍到达 `+0xf8554`，`+0xf858c` 仍产生 -5，最后仍返回一节点 `X-Neptune`
诊断树（value `-5|`）。两基址均完整返回；callback ledger 为 37，较正常 guard=1
continuation 的 29 项增加 8 项，故不能作正常路径等价或 signer 成功证据。实验只改写
一个 guard，未合成 table/vtable/snapshot，也未产生七神 header；guard 业务含义、
whole-request Python 差分、fresh signer 与线上验签仍未完成。见
[guard-reset evidence](../platforms/bytedance/tomato/evidence/vm9_request_output_reference_guard_reset_20261026.json)。


Chronological record of the Tomato / ByteDance signer work. Each entry states what was
reproduced, how many controls / negatives / rollback checks passed, and links the detailed
report. Moved verbatim out of the README; wording, numbers and links are unchanged.

2026-10-26：验证 bootstrap/request 的 output reference 实际内容。
两个基址各 1 次 fresh native continuation 返回合法 owning configuration tree、
counter 1，但树中只有 X-Neptune；原始 formatter 使用 signed status -5 和空 C string，
并非完整签名输出。native guard 从零经 `+0x32d514`（caller `+0x15e714`）置一，
request bytecode `+0xf8404` 因 `+0x3d1558` 低位为 1 跳至 `+0xf8554`，
`+0xf858c` 产生 -5。格式化、树插入与最终 pair 写入的对象/长度/hash 均闭合；
每次记录 29 个完整 VM callbacks。两组 continuation metadata 与上一份 dispatch-table
evidence 一致。无生产 owner、guard、callback/table 或 snapshot 输入改动；guard 的
业务含义、whole-request Python 差分、fresh signer 与线上验签仍未完成。见
[output-reference evidence](../platforms/bytedance/tomato/evidence/vm9_request_output_reference_fresh_20261026.json)。

2026-10-26：纠正五个 dispatch relocation slot 的 external-owner 推断。
真实原生地址修正 `-0x106e988` 把编码 addend 指向 `.data.rel.ro` 的五张表，
共 234 项 ELF relative relocation；handler word 减去 live `0x33dc5` bias。
两基址 **468 项 native selector controls** 与 **4 次 bootstrap/request runs**
通过；每次完整观察 1,191 次 table load/BR，有无外部 canary 页时，ledger、返回和
其余 6,168 个物理页的完整地址/字节流 SHA-256 一致。正式观察在新增 hook 后清理 Unicorn translation cache，
避免漏记 bootstrap 已翻译的 block。现有生产 dispatcher/nested owner 已有同类
运算，无生产代码修改、native snapshot 或 table/vtable 合成。这移除这些表的
“缺少外部 owner/writer”阻塞，未完成 whole-request 差分、fresh signer、live JVM
或线上验收。见 [dispatch encoding evidence](../platforms/bytedance/tomato/evidence/vm9_dispatch_table_encoding_fresh_20261026.json)。

2026-10-24：重跑 fresh ELF outer signer native 边界。两个 image base、四种 SDK
property profile、重定位 stack/mapping 共 **10 项 native controls** 通过；root flag、
singleton/configuration、child/handler callback pair、recursive publication mutex、warm
getter reuse 和 JNI/destructor publication ledger 均符合原生。该运行没有使用 native
输入快照、JVM 或真实 OS 线程，allocator/property/clock/virtual-thread 仍是显式服务，
因此只记为 **Sample verified** 边界，不计入 fresh Python signer、完整 Medusa 或线上
验签。见 [VM9 progress checkpoint](../platforms/bytedance/tomato/VM9_PROGRESS.md)。

同日复核 `cv-cat/DouYin_Spider` 上游 HEAD `d151f9c`。新增的浏览器 dtrait/指纹、
Cookie wire 顺序、creator `msToken`、passport 二次验证和直播 protobuf 仍是
**Static only** Web 会话/传输证据；源码没有发现六/七神 App header 生成器，
Douyin `verified_live_requests` 仍为空。见 [DouYin_Spider review](../platforms/bytedance/douyin/DOUYIN_SPIDER_REVIEW_20261015.md)。
2026-10-26：callback-object continuation 的 writer 观察升级为 source-slot provenance。
修订探针在 VM handler 入口先捕获 register-file backing，再记录 `+0x171268` 的
store。两个 image base 都确认 backing `0x7000ec58` 的 slot 3 经过多次 VM 写入，
目标对象 field 0 的 store 使用 `x14&0x1f=3`，读取值与写入值逐项一致，并在
slot-3 历史中找到最终的 `image+0x347f60` memcpy PLT target。该结果闭合了当前
continuation 内的 VM slot 来源，不等同于完整 runtime-table owner、whole-request
差分、fresh signer 或线上验收。见 [callback-object trace](../platforms/bytedance/tomato/evidence/vm9_bootstrap_request_callback_object_trace_fresh_20261026.json)。
2026-10-24：新增显式 provider-effect rollback journal。`EffectJournal` 为
allocator/JNI/OS provider 提供可嵌套 checkpoint、逆序 undo 和外层提交边界；native
service bridge 可选恢复 provider undo 与 live CPU 页面，owning request VM 可在异常时
回滚当前请求 checkpoint，并由 child dispatcher 和 Java facade 向下传递；signer-handle
发布、request state elapsed getter、second VM realtime wrappers、request-environment
acquisition/StringObject/logger callbacks、JNI availability wrapper、second-VM
allocation callback、formatter、consumer free tail、StringObject assignment 与两个
configuration reference getters、cached JNI reference callback、JSON string 与
StringObject fill、empty JSON reference、token string transform、token digest、token
cipher、token append tail、Base64 tail 与 allocated-printf paths 也可回滚
JNI/clock/allocator provider 效果。31 项 Python controls 与 31 项 rollback
controls 通过，默认
page-only 行为保持；该批不计入 native 差分，不声称 live JVM、真实 mapping 拓扑或完整
signer。见 [provider-effect report](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6255-explicit-provider-effect-rollback-journal2026-10-24-asiashanghai)。

同日 `GuestOS` 高层 map/unmap/name/protect 与 `register_os_region` 接入同一 opt-in
journal，4 项 Python controls、3 项 rollback controls 通过；mapping owner 的页面、
metadata 与游标可按 checkpoint 恢复。该批不计入 native 差分，不声称真实内核拓扑或
完整 allocator rollback。见 [GuestOS effect report](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6256-guestos-mapping-owner-effect-rollback2026-10-24-asiashanghai)。

`register_os_region` 同步接入 owner journal；2 项 captured-checkpoint controls 与 2 项
rollback controls 通过，恢复 region pages、arena metadata、mapping list 和游标，并覆盖
lifecycle malloc owner。该批
不计入 native 差分，不声称 fresh allocator 或真实内核拓扑。见 [region effect report](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6257-allocator-region-registration-effect-rollback2026-10-24-asiashanghai)。

The latest bounded root factory/caller runs from fresh ELF/TLS/reference
inputs without native entry snapshots. Eight controls match all32 terminal
slots and ordered effects (206 allocations/93 frees for the full factory).
Real allocator boot, outer signer/handle and fresh request signing remain
open. See the [root initialization report](platforms/bytedance/tomato/ROOT_INITIALIZATION.md)
for reproducible checks and the exact boundary.

Outer startup now independently reproduces the default main-thread caller and three deferred worker descriptors; worker TLS/support prefixes and executor context initialization are also verified. Condition/queue/executor scheduling now adds 256 native controls, including same-fresh-startup idle worker wait/stop/argument cleanup. All six default initialization callers now pass 24 fresh cold/hot controls. Their serial task composition passes four further controls, including 48 nested returns per cold execution and six distinct mapped regions. The earlier partial-arena once-completion claim is corrected. The same fresh startup now runs its nonempty default queue through all six task bodies, wait/stop, normal return and argument cleanup in four native controls; eight new rollback checks and eight idle-worker regressions pass. A further same-startup control runs the explicit bionic key cleanup phase and releases empty support/wrapper after argument cleanup; 20 key-dispatch and eight support-destructor controls pass. Emulated-TLS array cleanup, fallback chains, nonempty support loops and the actual registry tree destructor now add 62 native controls and 13 rollback checks, including fresh registration/key and actual registry init/exit compositions. Real executor shared/weak release and the matching-libc guest pthread_exit state machine add 70 native controls and 11 rollback checks. A same-fresh-startup nonempty worker now also completes the full guest joinable exit branch after its six default tasks. Detached list removal and owned guest mapping release are verified separately. Explicit allocator/TLS/OS services, unknown callbacks and support-associated state types, real thread creation/termination, real allocator boot and fresh request signing remain unfinished. See the [startup report](platforms/bytedance/tomato/STARTUP_INITIALIZATION.md).

番茄 JNI 后续检查点已验证原始 A JNI_OnLoad 返回、同次六个默认 caller / 48 嵌套
返回、wait-stop 和 argument free。新增 **2 个同次 TLS cleanup、2 个 guest joinable
exit 观察**，实际 support slot 清零并依次释放 argument/payload/wrapper；到达显式 OS
exit 服务。B 在两个基址运行原始 constructor/factory，自然返回并各发布 **121 个
非空 descriptor**；另 242 个 Python lookup 控制消费 native 生成 root，不能作为独立
Python factory 证明。独立 XOR prefix 另有 82 个对照（含两个实际 ELF blob）及 8 个回滚
通过，仍停在 reader 前；另两次 actual reader 在 Python XOR 输入下返回 0；
当时完整 Python reader AST 对照为 0。独立 u32 原语新增 258 个对照/7 个回滚；有符号 i32 原语另通过
1336 个对照/10 个回滚，失败时保留输出。section envelope/排序与
通用 custom/function/export/start/data count 新增 202 个对照/12 个回滚（含 8 项
实际 ELF section 输入）。后续 vector 扩容与 type section 又通过 102 / 372 个对照、
34 个回滚，包含 4 个实际 ELF 输入控制。回调参数/状态/type cells 已核对，返回仍是
受控服务。section 2 的 function/global import 又通过 254 个对照、14 个回滚，
含 6 项实际 ELF 输入；完整 1/2/3/7/12 组合每基址 300 次回调一致。后续 u64 读取通过
1438 个对照/10 个回滚，table/memory import 通过 234 个对照/15 个回滚；其中 6 项
为实际 function/global 输入加合成 table/memory，核对 19 字节 limits，转换临时指针。
section 4/5 定义又通过 **266 个对照、18 个回滚**，复用 limits 解析并独立启用；
数量/条目回调、import 索引偏移和 uint32 回绕一致。样本没有真实 section 4/5，
6 项组合使用实际 function/global 输入加合成定义，完整选取组合每基址 306 次回调。
有符号 i64 又通过 **1480 个对照、10 个回滚**；section 6 与初始化表达式通过
**390 个对照、26 个回滚**，其中 10 项含真实 ELF global 输入。独立 global 开关
与 16 字节显式工作区保留 end-only 的局部高字语义；GOT 操作码表重定位已对照。
真实 section 6 有 22 项，完整 1/2/3/6/7/12 组合每基址 455 次回调一致。
section 10 又通过 **228 个对照、15 个回滚**，包含 6 项真实 code 输入：121 个
函数体、54533 个原始指令字，完整选取组合每基址 55351 次回调。独立启用开关
和回调预算已验证；这里只读取指令字，尚未执行指令或构造实际 AST。
section 9 空元素列表、section 11 data 与独立 expression helper 又通过 **450 个对照、
33 个回滚、16 个 abort 边界检查**，其中 6 项含真实 ELF data；完整选取组合每基址
55369 次回调。两类 section 独立启用；非空元素列表的原生 abort 分支仍拒绝。
section 0 的五类特殊 custom 又通过 **860 个对照、32 个回滚**，含 10 项真实 ELF
custom 输入；全部实际 section 组合每基址匹配 55369 次回调。特殊 custom 默认关闭，
要求独立八字节工作区和每段记录预算。全量 AST 和完整 reader 仍未恢复。
实际 type/start/local group 数量/raw-word 五个 callback 与临时 callback 清理又通过
**308 个原生/Python 对照、54 个回滚**，含 32 项真实 ELF 类型输入。原生实际
vtable 执行，核对节点内容、分配/析构/free 顺序与每个副作用时的容器状态。
随后恢复 slot `+160` 的 176 字节 data record 容量预留、反向搬移和 `+2cc1ec`
非 deleting 析构：新增 **176 个对照、30 个回滚**，合成输入在两个基址均通过。
嵌套 vector 转移、目标 padding、发布和倒序释放一致。
随后 slot `+140` 的 data record 创建与追加通过 **148 个对照、105 个回滚**；
内嵌结果 sentinel、u32 截断、扩容发布和临时释放与原生一致，全部输入合成。
随后 slot `+158` 的 payload 写入与 parser length 参数修复通过 **104 个 AST 对照、
34 个参数对照、30 个回滚**，含 6 项实际 ELF payload 与 2 项实际 section 输入。
零长度保留原 payload；非零写入最后记录，扩容发布和释放顺序与原生一致。
随后 slot `+148/+150` 的 data expression frame、u32 修补和树节点删除通过
**148 个对照、36 个回滚**，全部输入合成。保存原始字节长度、左右旋转、释放顺序
及连续删除与原生一致；树 payload 的检查宽度修正为 4 字节。
随后 slots `+f0/+100/+108/+110/+118` 的零字、element 容量预留/创建/表达式
通过 **282 个对照、159 个回滚**；184 字节记录、144 字节嵌套记录的搬移和
倒序清理与原生一致，全部输入合成。复用同一 frame/raw/tree owner。
随后 slots `+120/+128/+130/+138` 的 element 结果类型、嵌套容量预留和
表达式创建/结束通过 **230 个对照、133 个回滚**；完整 u64 类型值、144 字节
记录的转移/释放和连续创建扩容与原生一致。六组旧回归 JSON 逐字节一致。
随后 slots `+c0/+c8/+d0/+d8/+e0/+e8` 的 instruction predicate、结束和
四种带类型常量通过 **398 个对照、122 个回滚**。返回 0/1、保留最外层 frame、
tag/数值分步扩容与原始浮点位一致；七组旧回归 JSON 逐字节一致。
随后 slots `+b8/+f8` 在已有 144 字节布局上追加 local group、结束并保存长度，
通过 **252 个对照、37 个回滚**。完整 u64 类型、u32 累计回绕、扩容与释放一致；
八组旧回归 JSON 逐字节一致。
随后 `+50` 恢复 function 创建、独立类型缓存与 144 字节记录清理，通过
**188 个对照、136 个回滚**。输出与缓存分别深拷贝类型，扩容、padding 和
析构顺序与原生一致；九组旧回归 JSON 逐字节一致。
随后 `+a8` 恢复 code-begin、双修补树处理和 56 字节 child 追加，通过
**284 个对照、100 个回滚**。logical function 选择、metadata、raw 起点、frame、
padding 与扩容释放一致；十组旧回归 JSON 逐字节一致。
随后 table `+58/+60` 恢复容量预留、48 字节记录与独立缓存，通过
**184 个对照、77 个回滚**。实际入口栈提供被复制的 padding；guest 字节没有
屏蔽，十一组旧回归 JSON 逐字节一致。
随后 memory `+68/+70` 恢复 40 字节记录、完整 descriptor 与独立缓存，通过
**272 个对照、65 个回滚**。两种默认 maximum、目标 padding 和搬移/析构
与原生一致；十二组旧回归 JSON 逐字节一致。
随后 global `+78/+80` 恢复 176 字节记录、24 字节独立缓存与记录析构，通过
**328 个对照、120 个回滚**。完整 type、mutable 低位、vector 转移与清理
顺序一致；十三组旧回归 JSON 逐字节一致。
随后 global expression `+88/+90` 恢复 frame、raw fixup 与完整 64 位 end，
并支持 global 内联 AST 的 local/结束回调，通过 **212 个对照、54 个回滚**；
十四组旧回归 JSON 逐字节一致。
AST 字符串复制基础另通过 **68 个对照、12 个回滚**，供后续 import/export 回调复用。
见 [字符串复制报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#627-ast-字符串复制基础2026-10-10-asiashanghai)。
Export AST 回调、五类节点克隆/删除与仅含 export 的输出清理另通过
**362 个对照、247 个回滚**，16 组旧回归 JSON 逐字节一致。
见 [export 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#628-export-ast-回调与专属输出清理2026-10-10-asiashanghai)。
五类 Import AST 回调与仅含 import 的输出清理另通过 **858 个对照、410 个回滚**；
17 组旧回归 JSON 逐字节一致。
见 [import 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#629-import-ast-回调与专属输出清理2026-10-10-asiashanghai)。
完整 output wrapper 清理另通过 **330 个对照、214 个回滚**；旧 import/export 两组回归逐字节一致。
见 [output 清理报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#630-完整-output-wrapper-清理2026-10-10-asiashanghai)。
已贯通 generic/type/function/start/data-count 与空 export 的 attached parser/AST，
通过 **214 项对照、83 项回滚**；旧 section、AST/cleanup 两组 JSON 逐字节一致。
见 [module 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#631-attached-parser-与有界-ast-module2026-10-10-asiashanghai)。
函数 import 的 heap 名称组合另通过 **180 项对照、43 项回滚**；默认关闭，
两名称均需至少 23 字节。旧 module/import 两组（1072/493）JSON 逐字节一致。
见 [函数 import module 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#632-heap-名称函数-import-的-attached-ast-组合2026-10-10-asiashanghai)。
短名称/空名称和长短混用另通过 **448 项对照、64 项回滚**，需开启额外 inline
opt-in；恢复真实 caller helper 写入。旧 module/heap 两组（394/126）JSON
逐字节一致。见 [inline import 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#633-inline-名称函数-import-与真实-caller-栈写入2026-10-10-asiashanghai)。
Table/memory/global 的长名称 attached import 另通过 **406 项对照、72 项回滚**，
恢复真实 descriptor、ABI 参数、AST 与 cache 清理；新开关默认关闭。旧三组
（842/190）JSON 逐字节一致；短名称的后续恢复见下方。
见 [其他 import 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#634-tablememoryglobal-import-的-attached-ast-组合2026-10-10-asiashanghai)。
Table/memory/global 的短名称和空名称组合另通过 **612 项对照、41 项回滚**，
需开启额外 inline other-import 开关；恢复 caller padding，默认关闭。旧四组
（1,248/262）JSON 逐字节一致，完整 signer 仍未完成。
见 [短名称其他 import 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#635-短名称其他-import-与-caller-栈传递2026-10-11-asiashanghai)。
Table/memory definitions 的实际 AST 组合另通过 **470 项对照、32 项回滚**，
新开关默认关闭，含 12 项 SP 移位、12 项高位 guest 和完整 record 检查。
八组旧回归（2,582/463）JSON 逐字节一致。
见 [definitions 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#636-tablememory-definitions-的-attached-ast-组合2026-10-11-asiashanghai)。
Global definitions 与初始化表达式的实际 AST 组合另通过 **398 项对照、37 项回滚**，
含 12 项 SP 移位、12 项高位 guest 与 780 个完整 global record 检查。
五组旧回归（1,614/315）JSON 逐字节一致。
见 [global module 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#637-global-definitions-与初始化表达式的-attached-ast-组合2026-10-11-asiashanghai)。
Code definitions 的实际 AST 组合另通过 **256 项对照、42 项回滚**，
含 8 项完整实际 ELF body 对照、12 项 SP 移位、12 项高位 guest；
另有 8 项主动截停的原生观察确认短输入不前进，原始指令字只保存不执行。
四组旧回归（1,124/235）JSON 逐字节一致。
见 [code module 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#638-code-definitions-的-attached-ast-组合2026-10-11-asiashanghai)。
完整实际 ELF 的 reader AST 已在两个基址通过：229328 字节输入、121 个
code bodies、54533 个 raw words、55369 次回调，input/guest/1 MiB heap/
effects/cleanup/globals 全量一致。本阶段共 **406 项对照、36 项回滚**；
前一版本的三组旧回归 **1502/99** JSON 逐字节一致，最终修复对其
实际执行范围的 AST 等价检查通过。见
[完整模块 reader AST 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#641-完整实际-module-的-reader-ast2026-10-11-asiashanghai)。
零条目 type 的 incoming X22 现已恢复，新增 **198 项对照、9 项回滚**；
同一最终版另通过 **36/77** 关联回归，包含两个完整实际 module。见
[零条目 type 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#642-零条目-type-与-incoming-x222026-10-11-asiashanghai)。
parse 指令格式转换已恢复，**434 项对照、10 项拒绝检查**通过。见
[parse codec 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#643-parse-指令格式转换2026-10-11-asiashanghai)。
parse 模块转换通过 **170 项对照、25 项回滚检查**，其中 4 项完整实际 ELF
每次匹配 139 个函数、54533 个 decoded words。见
[parse conversion 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#644-parse-模块转换与-builtin-catalog2026-10-11-asiashanghai)。
converted module 清理通过 **146 项对照、21 项回滚检查**。见
[converted cleanup 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#645-converted-module-清理2026-10-11-asiashanghai)。
instruction builder catalog 初始化通过 **40 项对照、22 项回滚检查**。见
[builder catalog 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#646-instruction-builder-catalog2026-10-11-asiashanghai)。
decoded instruction 构造通过 **116422 次原生对照、24 项回滚检查**，
含两份完整实际模块的全部指令。见
[runtime builder 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#647-decoded-instruction-运行时构造2026-10-11-asiashanghai)。
runtime 二次转换/root linking 通过 **3918 个 descriptor 对照、27 项回滚检查**，
覆盖全部 600 种副表规则。见 [runtime linking 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#648-runtime-descriptor-二次转换与-root-linking2026-10-11-asiashanghai)。
defined descriptor 构造与失败清理通过 **288 个原生对照、35 项回滚检查**，
含两份实际模块全部 109066 条指令。见 [defined descriptor 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#649-defined-descriptor-构造与失败清理2026-10-11-asiashanghai)。
builtin function catalog 通过 **32 个原生对照、198 个哈希对照、34 项检查**，
恢复 73 项名称/函数绑定。见 [builtin catalog 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#650-builtin-function-catalog-与名称哈希2026-10-11-asiashanghai)。
imported descriptor 通过 **106 个原生对照、36 项回滚检查**，
含两份 fresh 模块的全部 36 项函数导入。见 [imported descriptor 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#651-imported-descriptor-解析与构造2026-10-11-asiashanghai)。
root 构造通过 **62 个原生对照、34 项回滚检查**，
含两份实际模块的 278 个描述符、109066 条指令。见 [root 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#652-root-构造全局数据搬移与运行时链接2026-10-11-asiashanghai)。
factory 独立组合通过 **26 个原生对照、38 项回滚检查**。见 [factory 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#653-factory-独立组合与两层清理2026-10-11-asiashanghai)。
构造器通过 **2 份完整原生对照、22 项回滚检查**，242 个描述符发布槽一致。见 [构造器报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#654-构造器输入生成与描述符发布2026-10-11-asiashanghai)。
B 有界运行时通过 **48 项执行、6 项初始化、27 项回滚检查**。见 [运行时报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#655-b-运行状态与有界描述符执行2026-10-11-asiashanghai)。
共享 B callable 通过 **84 项原生对照、12 项回滚检查**，含52项A/queue回归。见 [callable 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#656-b-callable-的共享移动与清理2026-10-11-asiashanghai)。
B 主线程 startup 与两类真实导入回调通过 **28 项原生对照、41 项回滚检查**；每次19次分发、3个延后执行的线程请求、22项有序效果匹配。见 [startup 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#657-b-主线程-startup-与真实导入回调2026-10-11-asiashanghai)。
B worker 调用程序的指令扩展通过 **112 项 runtime 对照、4 项 startup 回归、40 项回滚检查**；实际 worker descriptor 使用显式导入 provider。见 [worker runtime 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#658-b-worker-的分支与组合指令2026-10-11-asiashanghai)。
B worker 完整算术与 CAS/memset 通过 **310 项 runtime 对照、30 项 builtin 对照、4 项 startup 回归、69 项回滚检查**；24项实际嵌套程序执行真实 memset 回调。见 [worker arithmetic 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#659-b-worker-完整算术与内存内置函数2026-10-11-asiashanghai)。
共享 once 已接入 B 六个控制字，**60 项原生对照、22 项回滚检查**通过；含24项A回归。见 [共享 once 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#660-b-复用共享-once-状态机2026-10-11-asiashanghai)。
B完整callable已恢复六个外层及48个嵌套程序，**18 项原生对照、36 项回滚检查**通过；每次cold任务120847次分发、6分配、6唤醒。见 [完整 callable 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#661-b-完整-worker-callable-与嵌套初始化2026-10-11-asiashanghai)。
B同次startup队列worker、TLS key清理及完整guest pthread_exit通过 **12 项原生对照、24 项回滚检查**。见 [队列与清理报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#662-b-同次-startup-的队列-worker-与清理2026-10-11-asiashanghai)。
另外四个ELF module constructor通过 **8 项原生对照、2 项原B回归、77 项回滚检查**，复用同一factory。见 [constructor报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#663-另外四个-elf-module-constructors2026-10-11-asiashanghai)。
六个ELF support constructor通过 **48 项原生对照、51 项回滚检查**，累计覆盖11/13个init_array入口。见 [ELF支持报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#664-六个-elf-support-constructors2026-10-11-asiashanghai)。
ELF guarded string constructor通过 **18 项原生对照、25 项回滚、12 项既有入口回归**，累计覆盖12/13个init_array成员。见 [guard报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#665-elf-guarded-string-constructor2026-10-11-asiashanghai)。
ELF configuration constructor通过 **16 项原生对照、72 项回滚**，既有 registry **38/14** 结果逐字节一致；13/13个init_array成员已有独立实现，完整顺序加载待验。见 [配置报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#666-elf-configuration-constructor2026-10-11-asiashanghai)。
完整13项init_array顺序组合通过 **4项原生对照、40项回滚**；共享堆/TLS/全局状态和全部存活页面匹配。完整二进制加载/链接待验。见 [顺序组合报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#667-elf-init_array-完整顺序组合2026-10-11-asiashanghai)。
完整样本ELF映射/符号链接通过 **10项映射对照、2项完整构造序列、42项拒绝**；990页与18481项重定位一致。见 [ELF加载报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#668-elf-映射与完整符号链接2026-10-11-asiashanghai)。
完整ELF构造→JNI→条件主线程startup通过 **4项原生对照、38项回滚**；finalizer callable另有32/9项检查。见 [完整JNI报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#669-完整-jni-与两条主线程-startup-组合2026-10-11-asiashanghai)。
同次executor/初始化queue与guest退出通过 **4项对照、28项回滚**。见 [完整worker报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#670-完整-jni-后的两条-worker-与-guest-退出清理2026-10-11-asiashanghai)。
Finalizer延时提交通过 **8项对照、24项callable、25项回滚**。见 [延时报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#671-jni-finalizer-的首条延时任务提交2026-10-11-asiashanghai)。
三条worker及完整guest退出通过 **4项完整对照、4项copied probe、47项回滚**。见 [finalizer报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#672-jni-finalizer-完整-worker-与-guest-退出2026-10-11-asiashanghai)。
实际延时callback与两段image VM通过 **4项完整对照、22项页面回滚**。见 [延时回调报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#673-实际延时-jni-callable-与两段-image-vm2026-10-11-asiashanghai)。
实际timed poll、转交与queue清理通过 **4项完整对照、20项页面回滚**。见 [timed转交报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#674-实际-timed-poll转交与-queue-清理2026-10-11-asiashanghai)。
三条worker协作等待、到期转交与完整退出通过 **4项完整对照、23项页面回滚**。见 [协作worker报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#675-三条-worker-协作等待转交与完整退出2026-10-11-asiashanghai)。
Java byte array转引用通过 **52项原生/Python对照、19项回滚**，见 [byte array报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#676-java-byte-array-转引用与实际诊断锁2026-10-11-asiashanghai)。
JNI引用字段、无参数方法和清理通过 **74项对照、18项回滚**，见 [JNI引用报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#677-jni-引用字段无参数方法与引用清理2026-10-11-asiashanghai)。
实际reference作用域与MD5生命周期通过 **80项对照、16项回滚**，见 [作用域报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#678-实际-reference-作用域与-md5-生命周期2026-10-11-asiashanghai)。
已初始化对象的live lookup通过 **48项对照、11项回滚**，见 [live lookup报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#679-已初始化对象的实际-live-java-lookup2026-10-11-asiashanghai)。
cold encoded SDK及其live lookup组合通过 **62项对照、13项回滚**，见 [cold SDK报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#680-cold-encoded-sdk-getter-与实际-live-lookup2026-10-11-asiashanghai)。
带整型/引用参数的JNI方法和静态字段通过 **140项对照、11项回滚**，见 [JNI member报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#681-带整型引用参数的-jni-方法与静态字段2026-10-11-asiashanghai)。
实际UTF构造及Java service查找通过 **42项对照、9项回滚**，见 [Java service报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#682-实际-utf-构造与-java-service-查找2026-10-12-asiashanghai)。
实际live initializer及cold lookup通过 **92项对照、6项回滚**，见 [initializer报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#683-实际-live-initializer-与-cold-lookup2026-10-12-asiashanghai)。
VM/callable/worker live服务接线通过 **6项原生对照、2项worker入口检查、16项回滚**，见 [provider报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#684-delayed-vmcallableworker-的-live-provider-接线2026-10-12-asiashanghai)。
实际request stack evaluator通过 **78项对照、1项请求VM入口检查、20项回滚**，见 [evaluator报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#685-实际-request-stack-evaluator-与请求-vm-接线2026-10-12-asiashanghai)。
实际boolean scope清理通过 **46项对照、1项请求VM入口检查、28项回滚**，见 [scope报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#686-实际-boolean-scope-清理与-elapsed-event2026-10-12-asiashanghai)。
实际JNI发布器与byte gate通过 **44项对照、1项请求入口检查、20项回滚**；请求到1019步，见 [发布器报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#687-实际-jni-发布器与请求-byte-gate2026-10-12-asiashanghai)。
实际请求对象构造通过 **60项对照、1项请求入口检查、34项回滚**；请求到1419步，见 [请求对象报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#688-实际请求对象构造与临时引用生命周期2026-10-12-asiashanghai)。
实际registry计数通过 **40项对照、1项请求入口检查、36项回滚**；请求到1444步，见 [计数报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#689-实际-registry-计数回调与拥有者-tls-接线2026-10-12-asiashanghai)。
实际树与iterator ABI通过 **24项对照、1项请求入口检查、13项回滚**；请求到1539步，见 [iterator报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#690-实际请求树构造与-iterator-abi2026-10-12-asiashanghai)。
进程析构导入与注册通过 **16项对照、1项请求入口检查、17项回滚**；请求到1558步，见 [注册报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#691-实际进程析构导入与注册2026-10-12-asiashanghai)。
填充字符串与wrapper通过 **40项对照、1项请求入口检查、20项回滚**；请求到1567步，见 [填充报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#692-实际填充字符串构造与-wrapper-字节参数2026-10-12-asiashanghai)。
树查询与C-string wrapper通过 **28项对照、1项请求入口检查、20项回滚**；请求到1812步，见 [collection报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#693-实际树查询与-c-字符串长度-wrapper2026-10-12-asiashanghai)。
guest table比较通过 **48项对照、1项请求入口检查、26项回滚**；请求到1995步，见 [比较报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#694-实际-guest-table-折叠比较与-singleton-接线2026-10-12-asiashanghai)。
树计数、value清理与iterator遍历通过 **128项对照、1项请求入口检查、40项回滚**；请求到2321步，见 [树遍历报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#695-请求树计数与-value-清理和-iterator-遍历2026-10-12-asiashanghai)。
局部树析构通过 **32项对照、1项请求入口检查、27项回滚**；请求到2329步，见 [局部树析构报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#696-请求局部树析构2026-10-12-asiashanghai)。
请求后续清理通过 **78项对照、1项入口检查、36项回滚**；空header/NULL JNI输入的VM在2475步返回，见 [请求清理与VM返回报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#697-请求对象与树删除清理和-vm-返回2026-10-12-asiashanghai)。
请求scoped tree构造通过 **24项对照、1项入口、31项回滚**，见 [scoped tree报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#698-请求-scoped-tree-reference-构造2026-10-12-asiashanghai)。
VM load/compare-store修复通过 **114项对照、1项入口、21项拒绝/回滚**，见 [VM load/store报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#699-vm-load-与串行-comparestore2026-10-12-asiashanghai)。
caller物理返回恢复通过 **16项原生对照、1项入口、26项拒绝**；25项全部页面不变，canary入口的新增分配映射保留。见 [caller返回报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6100-request-caller-物理返回2026-10-12-asiashanghai)。
NULL raw cleanup修复通过 **16项新增对照、6项回滚**；构造请求的105次有效packed输入、10次服务与物理返回一致。见 [整链有效字段报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6101-null-raw-cleanup-与整链有效字段2026-10-12-asiashanghai)。
ASCII case与request byte flag通过 **92项新增对照、8项回滚**；构造非空请求推进到2174步，尚未完成JNI输入转换。见 [ASCII/byte flag报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6102-ascii-case-与-request-byte-flag2026-10-12-asiashanghai)。
Byte search通过 **80项新增对照、12项回滚、8项扫描上限检查**；构造非空请求推进到2224步。见 [byte search报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6103-request-byte-search2026-10-12-asiashanghai)。
定长字符串请求分发通过 **18项新增对照、10项回滚**；构造非空入口推进到2243步，拒绝时保留64个新增allocator OS页。见 [sized dispatch报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6104-request-sized-string-dispatch2026-10-12-asiashanghai)。
二进制相等判断通过 **48项新增对照、8项回滚**，含16项actual libc memcmp；构造非空入口推进到2395步。见 [binary equality报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6105-request-binary-equality2026-10-12-asiashanghai)。
构造非空请求2395步的 **98次回调路径与有效packed输入** 与原native全部一致；substring body与完整非空等价仍未完成。见 [非空ABI报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6106-constructed-nonempty-request-effective-abi2026-10-12-asiashanghai)。
Field clone/substring通过 **74项新增对照、20项回滚**；构造非空入口推进到2510步。见 [substring报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6107-field-clone-与-substring2026-10-12-asiashanghai)。
CString/StringObject拼接与清理通过 **84项新增对照、28项回滚**；构造非空入口推进到2520步。见 [组合报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6108-cstringstringobject-拼接2026-10-12-asiashanghai)。
StringObject/CString构造通过 **68项新增对照、24项回滚**；非空入口在2520步遇到未恢复的matching-libc realloc。见 [对象/CString报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6109-stringobjectcstring-构造2026-10-12-asiashanghai)。
Matching-libc同类别realloc通过 **18项新增对照、28项回滚**；非空入口推进到2538步，下一StringObject搜索回调待恢复。见 [同类别realloc报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6110-matching-libc-同类别-realloc2026-10-12-asiashanghai)。
StringObject ASCII casefold搜索通过 **72项新增对照、20项回滚**；非空入口推进到2590步。见 [casefold搜索报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6111-stringobject-ascii-casefold-搜索2026-10-12-asiashanghai)。
StringObject ASCII CString pattern搜索通过 **76项新增对照、24项回滚**；非空入口推进到2761步。见 [CString搜索报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6112-cstring-pattern-搜索2026-10-12-asiashanghai)。
VM signed64乘法与低半部读取通过 **238项新增对照**；非空入口推进到2850步。见 [signed product报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6113-vm-signed-product-与-low-copy2026-10-12-asiashanghai)。
状态numeric member读取通过 **60项新增对照、18项回滚**；request state callback仍待接入。见 [state numeric报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6114-state-numeric-member-读取2026-10-12-asiashanghai)。
Lazy state service通过 **8项新增对照、7项回滚**，前置singleton136已初始化。见 [state service报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6115-lazy-state-service2026-10-12-asiashanghai)。
实际request state构造通过 **16项新增对照、7项回滚**；非空入口推进2911步。见 [request state报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6116-request-state-构造与清理2026-10-12-asiashanghai)。
实际request elapsed getter通过 **36项新增对照、12项回滚**；非空入口推进3167步。见 [request elapsed报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6117-request-elapsed-seconds2026-10-12-asiashanghai)。
实际request reference copy/hash64通过 **84项新增对照、6项回滚**；非空入口推进3257步。见 [request reference/hash报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6119-request-stringobject-table-hash642026-10-12-asiashanghai)。
实际request TLS读写通过 **34项新增对照**；非空入口推进3307步。见 [request TLS报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6120-request-tls-uint32-读写2026-10-12-asiashanghai)。
实际request binary transform组件通过 **24项新增对照、10项回滚**，外层caller仍待恢复。见 [transform报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6121-request-binary-transform2026-10-12-asiashanghai)。
实际request hex reference通过 **20项新增对照、8项回滚**；外层caller继续恢复。见 [hex报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6122-request-hexadecimal-reference2026-10-12-asiashanghai)。
原始MD5与scoped reference assignment通过 **54项新增对照、12项回滚**；外层getter和格式化继续恢复。见 [raw MD5报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6123-request-raw-md5-and-reference-assignment2026-10-12-asiashanghai)。
版本word getter通过 **40项新增对照、10项回滚**；外层两遍格式化继续恢复。见 [version报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6124-request-version-word2026-10-13-asiashanghai)。
两遍allocated printf通过 **36项新增对照、9项回滚**；外层组合与cleanup继续恢复。见 [allocated printf报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6125-request-allocated-printf2026-10-13-asiashanghai)。
外层suffix及raw free通过 **32项新增对照、11项回滚**；非空入口推进至3405步，继续恢复287168。见 [suffix报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6126-request-outer-suffix-and-raw-free2026-10-13-asiashanghai)。
metadata与unsigned printf通过 **46项新增对照、12项回滚**；非空入口推进至3520步。见 [metadata报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6127-request-metadata-formatting2026-10-13-asiashanghai)。
Base64 encode通过 **68项新增对照、10项回滚**；非空入口推进至3538步。见 [Base64报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6128-request-base64-encoder2026-10-13-asiashanghai)。
单byte StringObject通过 **30项新增对照、7项回滚**；入口推进至3550步。见 [character报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6129-request-character-string2026-10-13-asiashanghai)。
右端character-set trim通过 **64项新增对照、9项回滚**；入口推进至3559步。见 [right-set报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6130-request-right-character-set-trim2026-10-13-asiashanghai)。
左端character-set trim通过 **94项新增对照、11项回滚**；入口推进至3767步。见 [left-set报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6131-request-left-character-set-trim2026-10-13-asiashanghai)。
嵌套token VM caller与两次decode通过 **20项新增对照、8项回滚**，内层179步，下一random getter。见 [token VM报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6132-request-token-vm-caller-and-prefix2026-10-13-asiashanghai)。
random state、getter和actual consumer通过 **98项新增对照、15项回滚**。见 [random报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6133-request-random-state-and-getter2026-10-13-asiashanghai)。
嵌套random与actual外层consumer接线通过 **12项新增对照、5项回滚**，下一shared reader。见 [nested random报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6134-request-nested-random-continuation2026-10-13-asiashanghai)。
嵌套shared-reader consumer通过 **28项新增对照、7项回滚**，下一diagnostic scope。见 [nested readers报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6135-request-nested-shared-readers2026-10-13-asiashanghai)。
嵌套diagnostic consumers通过 **16项新增对照、5项回滚**，内层推进至231步。见 [nested scopes报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6136-request-nested-diagnostic-scopes2026-10-13-asiashanghai)。
嵌套string生命周期通过 **36项新增对照、8项回滚**，内层推进至287步。见 [nested lifecycle报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6137-request-nested-string-lifecycle2026-10-13-asiashanghai)。
嵌套string transforms通过 **46项新增对照、10项回滚**，内层推进至321步。见 [nested strings报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6138-request-nested-string-transforms2026-10-13-asiashanghai)。
嵌套scoped MD5通过 **32项新增对照、8项回滚**，内层推进至422步。见 [nested MD5报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6139-request-nested-scoped-md52026-10-13-asiashanghai)。
request轮密钥/分组helper通过 **32项新增对照、8项回滚**；caller待恢复。见 [round/block报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6140-request-round-schedule-and-block-helpers2026-10-13-asiashanghai)。
request cipher caller通过 **48项新增对照、10项回滚**；owning cross-bin realloc待恢复。见 [cipher caller报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6141-request-allocated-and-string-cipher-callers2026-10-13-asiashanghai)。
cross-bin realloc通过 **18项新增对照、9项回滚**，owning内层推进至430步。见 [cross-bin报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6142-matching-libc-cross-bin-small-realloc2026-10-13-asiashanghai)。
append/Base64 reference通过 **34项新增对照、8项回滚**，内层推进至505步。见 [append/Base64报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6143-request-nested-append-and-base64-reference2026-10-13-asiashanghai)。
nested printf通过 **36项新增对照、10项回滚**，内层推进至574步的return。见 [nested printf报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6144-request-nested-allocated-printf2026-10-13-asiashanghai)。
nested caller return通过 **32项新增对照、10项回滚**，owning外层推进至3879步。见 [nested return报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6145-request-nested-caller-return2026-10-13-asiashanghai)。
URL条件通过 **40项新增对照、7项回滚**，外层推进至3900步。见 [URL条件报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6146-request-url-condition2026-10-13-asiashanghai)。
第二VM caller/prefix通过 **20项新增对照、8项回滚**，owning内层推进至617步。见 [第二VM报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6147-request-second-vm-caller-and-prefix2026-10-13-asiashanghai)。
第二VM consumers通过 **153项新增原生对照、12项回滚**，owning第二VM推进至8184步。见 [second consumer报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6148-request-second-vm-consumers2026-10-13-asiashanghai)。
child VM caller/prefix通过 **26项新增原生对照、10项回滚**，owning child推进至290步。见 [child VM报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6149-request-child-vm-caller-and-prefix2026-10-13-asiashanghai)。
child VM四个实际consumer通过 **83项新增原生对照、13项回滚**，owning child推进至19295步并完成有界原生差分。见 [child consumer报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6150-request-child-vm-consumers2026-10-13-asiashanghai)。
environment helper caller/prefix通过 **33项新增原生对照、11项回滚**，owning helper推进至134步并完成有界原生差分。见 [environment helper报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6151-request-environment-helper-vm-callers-and-prefixes2026-10-14-asiashanghai)。
实际environment acquisition callback通过 **17项新增原生对照、6项回滚**，owning helper推进至214步。见 [environment acquisition报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6152-request-environment-acquisition-callback2026-10-14-asiashanghai)。
实际environment StringObject callbacks通过 **39项新增原生对照、9项回滚**，owning helper推进至226步。见 [StringObject报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6153-request-environment-stringobject-callbacks2026-10-14-asiashanghai)。
实际environment logger通过 **13项新增原生对照、9项回滚**，owning helper完成日志与清理并到262步VM退出边界。见 [logger报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6154-request-environment-logger-and-cleanup2026-10-14-asiashanghai)。
environment helper return通过 **53项新增原生对照、8项回滚**，child推进至19302步、下一204B80 JNI。见 [helper return报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6155-request-environment-helper-return2026-10-15-asiashanghai)。
204B80共享JNI语义通过 **32项新增原生对照、10项回滚**，保留finalizer既有行为。见 [availability报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6156-jni-static-method-availability2026-10-15-asiashanghai)。
实际availability wrapper通过 **26项新增原生对照、9项回滚**，返回值/声明保存帧/packed一致。见 [wrapper报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6157-jni-availability-wrapper2026-10-15-asiashanghai)。
child availability接线通过 **1项新增原生对照、6项入口拒绝**，child推进至19470步、下一2814E4环境获取。见 [child callback报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6158-child-jni-availability-callback2026-10-15-asiashanghai)。
child environment新增 **17项原生对照**，推进至19533步、下一28155C字符串构造。见 [child environment报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6159-child-environment-acquisition2026-10-15-asiashanghai)。
child字符串构造通过 **23项新增原生对照、8项回滚**，推进至19541步、下一256A18配置读取。见 [child strings报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6160-child-stringobject-construction2026-10-15-asiashanghai)。
child配置读取新增 **41项原生对照、12项回滚**，推进至19549步、下一28158C字符串析构。见 [child registry read报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6161-child-configuration-u32-read2026-10-15-asiashanghai)。
child析构新增 **17项原生对照、7项回滚**，19566步观察VM exit，物理返回仍待恢复。见 [child cleanup报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6162-child-stringobject-cleanup-and-vm-exit2026-10-15-asiashanghai)。
child物理返回新增 **23项原生对照、16项回滚**，second推进至8251步、下一2885D0字符串构造。见 [child return报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6163-child-physical-caller-and-wrapper-return2026-10-15-asiashanghai)。
second字符串构造新增 **23项原生对照、8项回滚**，推进至8261步、下一32A444共享读锁。见 [second strings报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6164-second-vm-stringobject-construction2026-10-15-asiashanghai)。
second共享读锁新增 **19项原生对照、11项回滚**，推进至8279步、下一26C858诊断scope。见 [second reader报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6165-second-vm-shared-reader-acquisition2026-10-15-asiashanghai)。
second诊断scope新增 **13项原生对照、7项回滚**，推进至8298步、下一26C9D0清理。见 [second diagnostic报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6166-second-vm-diagnostic-scope-entry2026-10-15-asiashanghai)。
second诊断scope清理新增 **21项原生对照、9项回滚**，推进至8309步、下一32A4FC释放。见 [second diagnostic cleanup报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6167-second-vm-diagnostic-scope-cleanup2026-10-15-asiashanghai)。
second共享读锁释放新增 **19项原生对照、12项回滚**，推进至8355步、下一24880C比较。见 [second reader release报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6168-second-vm-shared-reader-release2026-10-15-asiashanghai)。
second字符串比较新增 **27项原生对照、9项回滚**，推进至8405步、下一2485A4赋值。见 [second equality报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6169-second-vm-string-equality2026-10-15-asiashanghai)。
second字符串赋值新增 **37项原生对照、13项回滚**，推进至8416步、下一26CC8C随机数。见 [second assignment报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6170-second-vm-string-assignment2026-10-15-asiashanghai)。
second random新增 **17项原生对照、11项回滚**，推进至8532步、下一288658→257804。见 [second random报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6171-second-vm-random-callback2026-10-15-asiashanghai)。
second reference getter新增 **33项原生对照、13项回滚**，推进至8539步、下一288670→257880。见 [second reference getter报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6172-second-vm-reference-getter2026-10-15-asiashanghai)。
second cached u32新增 **27项原生对照、13项回滚**，推进至8760步、下一28868C→2633A4。见 [second cached u32报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6173-second-vm-cached-u32-getter2026-10-15-asiashanghai)。
second pair getter新增 **29项原生对照、10项回滚**，推进至8809步、下一2886B0→1CF55C。见 [second pair getter报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6174-second-vm-pair-reference-getter2026-10-15-asiashanghai)。
Java object bytes组合新增 **28项原生对照、12项回滚**，补齐26FE2C child；request边界仍为8809步。见 [Java object bytes报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6175-java-object-byte-reference-composition2026-10-15-asiashanghai)。
cached dispatch producer新增 **26项原生对照、13项回滚**，补齐1CF688组合；request边界仍为8809步。见 [cached dispatch bytes报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6176-cached-dispatch-byte-producer2026-10-15-asiashanghai)。
缓存初始化/刷新新增 **44项原生对照、18项回滚**，恢复1CF55C；request边界仍为8809步。见 [cached reference报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6177-cached-reference-initialization-and-refresh2026-10-15-asiashanghai)。
second缓存回调新增 **17项原生对照、8项回滚**，实际入口推进至8844步。见 [second cached reference报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6178-second-vm-cached-reference-callback2026-10-15-asiashanghai)。
second 独立 guard acquire 新增 **33 项原生对照、14 项回滚**，实际入口推进至 8902 步。见 [guard acquire 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6179-second-vm-static-guard-acquire2026-10-15-asiashanghai)。
second 环境常量回调新增 **21 项原生对照、8 项回滚**，实际入口推进至 8938 步。见 [环境常量报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6180-second-vm-environment-constant-callback2026-10-15-asiashanghai)。
second 字符串格式化新增 **27 项原生对照、12 项回滚**，实际入口推进至 8951 步。见 [格式化报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6181-second-vm-c-string-format-callback2026-10-15-asiashanghai)。
second guard release 新增 **25 项原生对照、12 项回滚**，实际入口推进至 9050 步。见 [release 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6182-second-vm-static-guard-release2026-10-15-asiashanghai)。
second 配置读取新增 **22 项原生对照**，复用 12 项既有回滚证据，实际入口推进至 9374 步。见 [配置读取报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6183-second-vm-configuration-u32-read2026-10-15-asiashanghai)。
second 时钟回调新增 **15 项原生对照、10 项回滚**，实际入口推进至 9557 步，下一 NULL target 待排查。见 [时钟报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6184-second-vm-realtime-unsigned-seconds2026-10-15-asiashanghai)。
second PID 回调新增 **26 项原生对照、12 项回滚**，真实导入来源已确认，实际入口推进至 9729 步。见 [PID 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6185-second-vm-process-id-callbacks2026-10-15-asiashanghai)。
second 线程指针缓存新增 **15 项原生对照、7 项回滚**，实际入口推进至 9752 步。见 [线程指针报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6186-second-vm-cached-thread-pointer2026-10-15-asiashanghai)。
second JNI环境获取新增 **17 项原生对照**，复用旧回滚6项，入口推进至9780步。见 [环境报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6187-second-vm-environment-acquisition2026-10-15-asiashanghai)。
second加锁字段读取新增 **19项原生对照、13项回滚**，入口推进至9813步。见 [加锁读取报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6188-second-vm-locked-pointer-getter2026-10-15-asiashanghai)。
second树指针读取新增 **41项原生对照、18项回滚**，入口推进至9940步。见 [树指针读取报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6189-second-vm-tree-pointer-getter2026-10-15-asiashanghai)。
second冷缓存标识符新增 **45项原生对照、19项回滚**，入口推进至9950步。见 [标识符工厂报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6190-second-vm-cold-cached-identifier2026-10-15-asiashanghai)。
second分配回调新增 **22项原生对照、9项回滚**，入口推进至9998步。见 [分配回调报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6191-second-vm-allocation-callback2026-10-15-asiashanghai)。
second字符串格式回调新增 **21项原生对照、12项回滚**，入口推进至10009步。见 [字符串格式回调报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6192-second-vm-string-format-callback2026-10-15-asiashanghai)。
second字符串拼接新增 **17项原生对照、8项回滚**，入口推进至10021步。见 [字符串拼接回调报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6193-second-vm-string-pair-callback2026-10-15-asiashanghai)。
second摘要引用新增 **33项原生对照**，保留旧8项回滚，入口推进至10030步。见 [摘要引用回调报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6194-second-vm-digest-reference-callback2026-10-15-asiashanghai)。
second CRC新增 **33项原生对照、18项回滚**，入口推进至10059步。见 [CRC回调报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6195-second-vm-crc-callback2026-10-15-asiashanghai)。
second释放新增 **17项原生对照、12项回滚**，入口推进至10070步。见 [释放回调报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6196-second-vm-deallocation-callback2026-10-15-asiashanghai)。
second删除析构新增 **17项原生对照、12项回滚**，入口推进至10101步。见 [删除析构报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6197-second-vm-deleting-destructor2026-10-15-asiashanghai)。
second空JSON引用新增 **25项原生对照、16项回滚**，入口推进至10110步。见 [empty JSON报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6198-second-vm-empty-json-reference2026-10-16-asiashanghai)。
second全局u32读取新增 **17项原生对照、10项回滚**；入口在10118步遇到未实现opcode34。见 [global u32报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6199-second-vm-global-unsigned-word2026-10-16-asiashanghai)。
VM uint32转double新增 **32项原生对照、6项拒绝检查**，second prefix恢复返回至10124步。见 [转换报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6200-vm-uint32-to-double2026-10-16-asiashanghai)。
JSON数值写入新增 **69项原生对照、16项拒绝或回滚检查**，second prefix推进到10131步。见 [数值写入报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6201-json-number2026-10-16-asiashanghai)。
第二global getter新增 **17项原生对照、10项拒绝或回滚检查**，second prefix推进到10150步。见 [getter报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6202-second-global-u32-b2026-10-16-asiashanghai)。
第二environment helper新增 **27项原生对照、14项拒绝或回滚检查**，second prefix推进到10169步。见 [helper报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6203-second-environment-helper2026-10-16-asiashanghai)。
第三global getter新增 **17项原生对照、10项拒绝或回滚检查**，second prefix推进到10208步。见 [第三getter报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6204-second-global-u32-c2026-10-16-asiashanghai)。
对象原子字段读取新增 **19项原生对照、14项拒绝或回滚检查**，执行到10266步/未恢复指令边界。见 [原子读取报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6205-second-atomic-u322026-10-16-asiashanghai)。
VM int32转double新增 **32项原生对照、6项拒绝检查**，second prefix恢复返回至10294步。见 [有符号转换报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6206-vm-int32-to-double2026-10-16-asiashanghai)。
second TLS getter新增 **15项原生对照、15项拒绝或回滚检查**，prefix到10320步。见 [TLS读取报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6207-second-tls-u322026-10-16-asiashanghai)。
五参数64位unsigned格式化新增 **17项原生对照、16项拒绝或回滚检查**，prefix到10332步。见 [格式化报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6208-second-five-argument-format2026-10-16-asiashanghai)。
JSON字符串插入新增 **53项原生对照、24项拒绝或回滚检查**，prefix到10341步。见 [字符串报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6209-second-json-string2026-10-16-asiashanghai)。
数字字符串构造新增 **31项原生对照、34项拒绝或回滚检查**，prefix到10403步。见 [数字字符串报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6210-second-numeric-string2026-10-16-asiashanghai)。
配置字符串查询新增 **29项原生对照、24项拒绝或回滚检查**，prefix到10471步。见 [配置字符串报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6211-second-configuration-string2026-10-18-asiashanghai)。
JSON布尔插入新增 **41项原生对照、22项拒绝或回滚检查**，prefix到10481步。见 [JSON布尔报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6212-second-json-bool2026-10-18-asiashanghai)。
JSON序列化与引用构造新增 **49项原生对照、36项拒绝或回滚检查**，prefix到10494步。见 [JSON序列化报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6213-second-json-print2026-10-18-asiashanghai)。
普通锁导入与回调新增 **15项原生对照、24项拒绝或回滚检查**，prefix到10599步。见 [普通锁报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6214-second-mutex-lock2026-10-18-asiashanghai)。
实时毫秒回调新增 **15项原生对照、14项拒绝或回滚检查**，prefix到10651步。见 [实时毫秒报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6215-second-realtime-milliseconds2026-10-18-asiashanghai)。
Protobuf长度回调新增 **53项原生对照、35项拒绝或回滚检查**，prefix到10662步。见 [Protobuf长度报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6216-second-protobuf-packed-size2026-10-18-asiashanghai)。
字符串填充新增 **29项原生对照、26项拒绝或回滚检查**，prefix到10671步。见 [填充报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6217-second-string-fill2026-10-18-asiashanghai)。
Protobuf编码新增 **57项原生对照、32项拒绝或回滚检查**，706字节输出一致，prefix到10680步。见 [编码报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6218-second-protobuf-pack2026-10-18-asiashanghai)。
显式解锁新增 **15项原生对照、24项拒绝或回滚检查**，prefix到10788步。见 [解锁报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6219-second-mutex-unlock2026-10-18-asiashanghai)。
JSON清理新增 **53项原生对照、30项拒绝或回滚检查**，prefix到11108步。见 [清理报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6220-second-json-delete2026-10-18-asiashanghai)。
配置查找与嵌套引用新增 **19项原生对照、33项拒绝或回滚检查**，prefix到11118步。见 [配置查找报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6221-second-configuration-lookup2026-10-18-asiashanghai)。
解码引用新增 **31项原生对照、33项拒绝或回滚检查**，prefix到11128步。见 [解码引用报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6222-second-decoded-reference2026-10-18-asiashanghai)。
二进制字符串复制新增 **31项原生对照、29项拒绝或回滚检查**，prefix到11263步。见 [复制报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6223-second-string-clone2026-10-18-asiashanghai)。
显式长度字符串构造新增 **35项原生对照、28项拒绝或回滚检查**，prefix到86800步。见 [构造报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6224-second-sized-string2026-10-18-asiashanghai)。
内存填充新增 **50项原生对照、20项拒绝或回滚检查**，prefix到93021步。见 [填充报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6225-second-memory-fill2026-10-18-asiashanghai)。
条件字符串清理新增 **34项原生对照、19项拒绝或回滚检查**，prefix到96519步。见 [清理报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6226-second-flagged-cleanup2026-10-18-asiashanghai)。
Base64引用构造新增 **31项原生对照、33项拒绝或回滚检查**，prefix到96588步。见 [Base64报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6227-second-base64-reference2026-10-18-asiashanghai)。
格式化分配新增 **50项原生对照、39项拒绝或回滚**，second到96740步的未恢复返回边界。见 [格式化报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6228-second-allocated-printf2026-10-19-asiashanghai)。
Second返回新增 **21项原生对照、15项拒绝检查**，outer推进至4000步。见 [second返回报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6229-second-vm-return2026-10-19-asiashanghai)。
外层配置写入新增 **39项原生对照、64项拒绝检查**，构造request在5182步返回（second使用私有预算）。见 [配置写入报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6230-outer-configuration-set2026-10-20-asiashanghai)。
公共服务传入与执行预算恢复，构造request在公共调用参数下5182步返回，新增30项拒绝检查。见 [公共服务报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6231-public-second-services2026-10-20-asiashanghai)。
JNI header输出数组组件已恢复，新增42项双基址原生对照和42项回滚检查。见 [JNI数组报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6232-cached-class-jni-header-array2026-10-20-asiashanghai)。
JNI String class冷分支恢复，新增24项原生对照和16项回滚检查；构造request的7项结果成功转为14个Java元素。见 [冷class报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6233-cold-string-class-and-constructed-output2026-10-20-asiashanghai)。
JNI header输入和树引用释放恢复，新增72项原生对照、32项回滚；synthetic输入输出及树清理通过。见 [header输入报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6234-jni-header-input-and-tree-reference-release2026-10-20-asiashanghai)。
child请求分发及结果所有权恢复，新增36项原生对照、18项回滚；fresh Java输入到owning VM到14元素输出及清理的构造链通过，JNI/OS仍为显式服务。见 [分发器报告](../platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6236-signer-child-request-dispatch2026-10-20-asiashanghai)。
完整signer仍未完成。见
[AST/清理报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#612-实际-ast-callback-与临时清理2026-10-09-asiashanghai)。
[Data reserve/析构报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#613-data-record-容量预留搬移与析构2026-10-09-asiashanghai)。
[Data 创建报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#614-data-record-创建与追加2026-10-09-asiashanghai)。
[Data payload 与 length 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#615-data-payload-写入与-parser-length-参数修复2026-10-09-asiashanghai)。
[Data expression 与树删除报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#616-data-expression-frameu32-修补与树节点删除2026-10-09-asiashanghai)。
[Element 回调与清理报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#617-element-回调与嵌套记录清理2026-10-09-asiashanghai)。
[Element 嵌套表达式报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#618-element-结果类型与嵌套表达式2026-10-09-asiashanghai)。
[Instruction 与常量报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#619-instruction-predicate-与带类型常量2026-10-09-asiashanghai)。
[Local group 与结束报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#620-local-group-与函数结束回调2026-10-09-asiashanghai)。
[Function 创建与清理报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#621-function-创建类型缓存与清理2026-10-09-asiashanghai)。
[Code-begin 与修补树报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#622-code-begin双修补树与-child-追加2026-10-09-asiashanghai)。
[Table 与栈 padding 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#623-table-预留创建与显式栈-padding2026-10-09-asiashanghai)。
[Memory 与独立缓存报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#624-memory-预留创建与独立缓存2026-10-09-asiashanghai)。
[Global 与记录清理报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#625-global-预留创建与记录清理2026-10-09-asiashanghai)。
[Global expression 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#626-global-expression-与内联-ast-回调2026-10-10-asiashanghai)。
真实 OS 线程/allocator、独立 Medusa 与 fresh 签名仍未完成，
完整 Python bootstrap 对照仍为 **0**。详见
[原始 JNI 与同次 worker 报告](platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md)。

Owning request VM execution now lives in a production module with strict callback and Java facade adapters. Two Python prefix checks and25 refusal/rollback checks pass; the constructed chain returns14 Java elements with complete scoped cleanup. No historical native groups replayed; complete signing remains unfinished. See the [owning entry report](../platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6237-reusable-owning-request-vm-entry2026-10-20-asiashanghai).


## 2026-10-20：VM9 live native provider bridge

公开CPU页面/provider桥与opt-in输入页映射新增2项native GetEnv对照和13项拒绝检查。
实际original287474完整返回，391回调与七项返回值一致；1432/1439页一致，7页libc/栈
差异保留为未完成，整段探索不计入已验收native数量。累计3559native/1650checks。
未重跑历史native组，完整signer仍未完成。
见 [6.238报告](../platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6238-live-native-provider-bridge2026-10-20-asiashanghai)。

## 2026-10-20：VM9 matching libc clock cache

共享时钟provider前恢复匹配bionic guard/cache，新增8项native对照、14项拒绝。
整段original287474保持391回调与七项返回值一致；1433/1439页相同，剩余2页dtoa和4页栈。
最后写入探针将dtoa定位到JSON打印回调223；完整内存等价和完整signer仍未通过。
累计3567native/1664checks；未重跑历史native组。见
[6.239报告](../platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6239-matching-libc-clock-cache2026-10-20-asiashanghai)。

## 2026-10-20：VM9 matching libc integer dtoa

显式数值服务恢复已观察整数double的dtoa静态池与free链，经公开owning入口完成9次实际调用。
新增16项原始对照、29项拒绝/页面回滚；默认17位路径保留。整段391回调及七项返回值一致，
1435/1439页相同，全部libc页一致，剩余4页栈残留。通用float、完整内存等价与完整signer仍未完成。
累计3583native/1693checks，未重跑历史native组。见
[6.240报告](../platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6240-matching-libc-integer-dtoa2026-10-20-asiashanghai)。

## 2026-10-24：VM9 request-environment provider rollback

`apply_request_environment_acquisition_callback` 现在接受可选
`EffectJournal`；second VM 向 helper/child 继续传递同一 journal。新增失败
acquire-environment provider 控制同时恢复 guest page transaction 与外部 ledger，
默认 page-only 行为保持不变。provider evidence 更新为 31 Python / 31 rollback
controls；Python compile、public scan、diff check 和既有 Rust tests 继续按当前
工作区验证，live JVM、完整 signer 与完整 second/request 物理内存等价仍未验证。
见 [provider rollback 报告](../platforms/bytedance/tomato/REQUEST_JNI_STARTUP_WORKERS.md#6255-explicit-provider-effect-rollback-journal2026-10-24-asiashanghai)。

同一批继续覆盖 request-environment `StringObject` 构造/析构 wrapper；显式
allocation/free provider 失败时，object/payload guest 页面与外部 ledger 一起回滚，
默认 page-only 路径不变。

环境 logger callback 也加入同一 opt-in 边界；logger provider 失败时其 staged
guest 页面和外部 ledger 一起回滚。

JNI availability wrapper 也加入同一 opt-in 边界；provider 失败时 wrapper 的 staged
guest 页面和外部 ledger 一起回滚，默认 page-only 调用保持兼容。

second-VM allocation callback 也加入同一 opt-in 边界；allocator provider 失败时 packed
guest 页面和外部 allocation ledger 一起回滚。

second-VM formatter callback 也加入同一 opt-in 边界；formatter provider 失败时 staged
guest 页面和外部 formatter allocation ledger 一起回滚。

second-VM consumer free tail 也加入同一 opt-in 边界；free provider 失败时 staged guest
页面和外部 free ledger 一起回滚。

second-VM StringObject assignment 也加入同一 opt-in 边界；assignment provider 失败时
staged guest 页面和外部 assignment ledger 一起回滚。

second-VM configuration reference/pair getters 也加入同一 opt-in 边界；reference provider
失败时各自的 staged guest 页面和外部 reference ledger 一起回滚。

second-VM cached JNI reference callback 也加入同一 opt-in 边界；JNI/reference provider
失败时 staged guest 页面和外部 ledger 一起回滚。

second-VM JSON string 与 StringObject fill callbacks 也加入同一 opt-in 边界；provider
失败时各自的 staged guest 页面和外部 allocator ledger 一起回滚。

second-VM empty JSON reference callback 也加入同一 opt-in 边界；provider 失败时 staged
guest 页面和外部 reference ledger 一起回滚。

second-VM token string transform 与 token digest callbacks 也加入同一 opt-in 边界；
provider 失败时各自的 staged guest 页面和外部 ledger 一起回滚。

second-VM token cipher callback 也加入同一 opt-in 边界；provider 失败时 staged guest
页面和外部 cipher allocation ledger 一起回滚。

second-VM token append tail 与 Base64 tail callbacks 也加入同一 opt-in 边界；provider
失败时各自的 staged guest 页面和外部 ledger 一起回滚。

second-VM allocated-printf callback 也加入同一 opt-in 边界；provider 失败时 staged
guest 页面和外部 allocator ledger 一起回滚。



## 2026-10-26：request continuation evidence redaction and callback target correction

The fresh same-CPU continuation probes now publish only bounded summaries rather than
raw import, callback, tail, or unmapped traces. The summary retains import-name counts,
the first `memcpy` argument shape, callback target offsets, stop state, output-reference
nonzero status, and runtime-page read/write counts. Re-running both image bases preserved
the prior observations: the memcpy probe reaches the oracle STOP after 99,927 native
instructions and 194 imports; the URL-only probe reaches the real `image+0x347f60`
memcpy PLT and then records one unserviced unmapped stop. This remains a native
continuation boundary, not a whole-request differential, fresh standalone signer, or
online acceptance result.

## 2026-10-26：outer loader candidate opcode closure

The static owner inventory now asserts 24 decoded instructions in the candidate
`+0x18a314 → +0x184ad4` loader path. The bytes confirm `x0=path`, `dlopen(path, 2)`,
the loaded span `[x22, x8)` and `x20=x8-x22`, anonymous syscall 222, old mapping
`munmap`, `MAP_FIXED` replacement `mmap`, two segment copies, temporary `munmap`, and
`dlclose`. The scan still finds no direct writer for the five runtime relocation slots;
this closes the candidate's static contract only and does not prove execution, table
ownership, handler contents, or signer output.

## 2026-10-27：APK Java-to-native loader handoff provenance

The APK-side init chain is now checked through `MSManagerUtils.init -> g.c -> n3.a -> p3.a`.
`p3` first uses `System.loadLibrary(name)` and, on failure, the `h` extractor scans
`ApplicationInfo.sourceDir` and `splitSourceDirs` for the ABI-qualified entry before
calling `System.load` on the private `lib` path. The pinned DSO remains byte-identical
to `lib/arm64-v8a/libmetasec_ml.so` in the fixed APK.

This closes Java library provenance and the handoff into the native loader. It does not
show native `+0x184ad4` execution, populate the `0x13700000` descriptor mapping, or
identify the callback/runtime-table owner. The fresh child continuation therefore still
stops at `+0x2859dc` with `x3=0`; whole-request differential, standalone signer, and
online acceptance remain open. See [APK Java loader handoff](../platforms/bytedance/tomato/evidence/vm9_dso_java_loader_provenance_fresh_20261027.json).

2026-11-05：新增官方 OkHttp/r4 运行时栈的脱敏证据。真实回调栈以
`OkHttp3SecurityFactorInterceptor -> okhttp3.RealCall -> ms.bd.c.r4` 为前段，
窗口内返回六个七神键。Java bridge 的 identity 字段在冷启动与热进程表现不稳定，
因此记录为“入口/返回字段配对”，不记录为 Java 对象身份闭合；Cronet、standalone
signer、整请求差分和线上验签仍未完成。

2026-11-05：新增官方阅读窗口的 r4 多请求复核。30 秒 attach 中观察到 19 次
`ms.bd.c.r4.onCallToAddSecurityFactor`：18 次为完整六头，`X-Medusa` 长度为
1272 或 1276；另 1 次为单独的 `X-Neptune` 结果并单独计数。Cronet 两个
`addSecurityFactor` 入口和 `CronetUrlRequestContext.o0` 均已安装但事件数为 0。
证据只保留长度、名称和摘要，未建立 Cronet 对象身份或线上验签；详见
`platforms/bytedance/tomato/evidence/vm9_networkparams_runtime_window_20261105.json`。
2026-11-06：重新执行 outer graph fresh differential 四项 controls，并把 allocation
308 的旧 padding attribution 固化为 verifier 约束。两个 image base、`absent`/
`sdk_30` 均保持核心对象图和默认 logger 语义一致；四个 96 字节临时向量的全部
差异都落在四个 24 字节 C-string 槽的 NUL 后未使用尾部。该项只标记语义字节相等，
不提升为完整 native state、独立 signer、整请求差分或线上验签。详见
`platforms/bytedance/tomato/evidence/vm9_outer_graph_fresh_20261106.json`。

2026-11-06：新增 `vm9_claim_matrix_20261106` 交叉证据门禁，复核 12 份 Cronet、
OkHttp、NetworkParams 和 outer graph 记录中的所有未闭合标志均仍为 `false`。
设备上的最小原生 hook 虽安装了 r4、NetworkParams、Cronet manager 与 `o0`，但目标
进程随后进入 ANR，未产生新的回调事件；因此没有新增 Cronet 或完整 signer 结论。

2026-11-06：将官方进程的一份未跟踪多请求捕获转成脱敏摘要。130 次 r4 回调中，126 次
返回六个标准七神键，4 次返回 `X-Neptune`；130 个栈都包含 OkHttp3 安全因子拦截器和
`okhttp3.RealCall`，没有 Cronet 栈帧。受限栈前缀中 31 次保留 NetworkParams；所有
URL、header 值和不稳定 identity 字段均未作为证据。该结果加强当前窗口的 OkHttp 路径
覆盖，不改变 Cronet、完整 signer、整请求差分或线上验签的未闭合状态。

2026-11-06：重新执行 request VM 五组 dispatch table fresh continuation。两个 image base、
外部 canary 存在/缺失共 4 项 controls，均观察到 1191 次 table load；两基址各完成 234
项 selector controls。加载 word 与 pinned ELF `.data.rel.ro` 的相对 relocation 一致，
没有 relocation slot 或 table 写入，外部 dispatch mapping 对该 continuation 不是必需的。
父 probe 仍使用显式 JNI/OS/import services，因此 whole-request native differential、
standalone signer 和线上 header acceptance 继续未完成。详见
`platforms/bytedance/tomato/evidence/vm9_dispatch_table_encoding_fresh_20261106.json`。

2026-11-07：在设备恢复到 2 GB 内存并切换匹配的 Frida 17.24.3 服务后，官方未修改
7.2.5.32/72532 主页/推荐页做了新的 120 秒 attach。捕获到 21 次 `r4` 安全因子回调，
全部返回六个七神键，`X-Medusa` 长度为 1288 或 1292；17 次响应反序列化均为 HTTP 200，
业务码为 0 的 14 次、-2002 的 3 次。所有回调栈均进入 OkHttp 拦截器和 `okhttp3.RealCall`，
没有 Cronet 栈帧或 Cronet 入口事件。该窗口继续只闭合 OkHttp 路径覆盖，不提升为
Cronet 六头链、standalone signer、整请求差分或线上验签。详见
`platforms/bytedance/tomato/evidence/vm9_networkparams_runtime_fresh_20261107.json`。

2026-11-20：在当前原版 `0x171` suffix digest continuation 上继续到第五个
main-image SVC 前，保持 400000 指令窗、2 次 handler read、4 个 main-image
SVC 的既有上限。捕获停于 `+0x271dbc`，syscall 169；现场 `x0=sp+8`、
`x1=NULL`、`x8=0xa9`、`LR=image+0x272924`。pinned ELF 静态绑定验证了
`+0x271d9c..+0x271dcc` 的 syscall thunk 和 `+0x272920..+0x272954` 的
调用/返回路径，确认 169 是 `gettimeofday`，并解析成功时读取 timeval 秒、
失败时选择 `-1` 及可选输出写回。真实 ELF/Bionic 新捕获、replay 和 10 项
篡改证据拒绝通过。证据只闭合 SVC 前现场与静态返回路径关系；handler 和
动态返回、suffix 返回、完整配置、普通 Cronet 六头、完整 signer 与线上验签
仍未验证。详见
`platforms/bytedance/tomato/evidence/vm9_native_171_gettimeofday_return_20261120.json`。

2026-11-21：从 `+0x16aa4c` 的 VM 恢复点继续执行诊断回调 wrapper
`+0x288530` 和目标 `+0x26c858`。24 字节 descriptor 将目标、对象和输入字
`0x136d9140` 绑定；61 个目标指令观察点后回到 `+0x16aa4c`，停止在恢复指令
之前。24 字节对象仅计数字段从 `0x40906d13` 变为 `0x40916d13`，malloc 增量
为 1，显式 service、JNI、libc SVC 和 main-image SVC 账本不变。冻结 evidence、
16 项篡改拒绝及 fresh replay 已通过。该边界未覆盖后续清理和 suffix 返回；
完整 standalone signer、普通 Cronet 六头、Android 与线上验收仍未验证。详见
`platforms/bytedance/tomato/evidence/vm9_native_171_diagnostic_scope_entry_dynamic_20261121.json`。

同一原生回放从 `+0x16aa4c` 继续观察 1168 个 VM 指令，在 `+0x16aa48`
执行 `blr x8 -> +0x288540`，descriptor 三条指令解析到 diagnostic cleanup
目标 `+0x26c9d0`。目标参数与前一 scope-entry callback 更新的对象一致；记录停在
清理 body 之前。此 continuation 未增加 malloc、explicit service、JNI 或 libc/main
SVC 账本，冻结 evidence 和 18 项篡改拒绝通过。清理 body 和之后的 VM continuation
仍未闭合，完整 signer、普通 Cronet 六头和线上验收仍未验证。详见
`platforms/bytedance/tomato/evidence/vm9_native_171_diagnostic_cleanup_entry_dynamic_20261121.json`。

继续执行同一 scope 的原生 cleanup body `+0x26c9d0`，记录 50 条目标与匹配
Bionic 指令以及 `+0x16aa4c` 的返回边界；该恢复指令执行前停止。mutex 在 `+0x347f10` 执行
pthread unlock，状态/owner 从 `0x4001/137` 恢复到 `0x4000/0`；24 字节 scope
对象及其摘要保持不变，X0 返回零。allocator、explicit service、JNI、libc SVC
及 main-image SVC 账本均无增量；冻结 evidence、16 项篡改拒绝和 fresh replay 通过。
恢复后的 VM 指令、suffix 返回及完整 standalone signer 仍未验证。详见
`platforms/bytedance/tomato/evidence/vm9_native_171_diagnostic_cleanup_return_dynamic_20261121.json`。

2026-11-22：沿用 20261121 捕获批次，从诊断 cleanup 返回继续，通过
`+0x16aa48 -> +0x2885e0 -> +0x32a4fc` 执行共享读锁释放。descriptor 选择的
receiver 与先前 acquire 相同；`+0x88` 的 reader count 从 1 减为 0，观察的
`0x90` 字节对象除计数字段外保持不变，释放后完整字节恢复到 acquire 之前。
原版 lock/unlock helpers 执行，mutex、SP 与 X19-X29 恢复，X0=0 返回
`+0x16aa4c`，观察在该恢复指令执行前停止。allocator、explicit service、JNI、
libc/main-image SVC 账本无增量。冻结验证和 27 项篡改拒绝通过，fresh replay
与冻结 evidence 完全一致。证据覆盖当前单一 class0 control；未将原生
快照输入 Python 模型。writer/signal/wait、physical PAC、后续 VM、suffix 返回、
完整 signer、普通 Cronet 六头及线上验收仍未验证。见
[共享读锁释放证据](../platforms/bytedance/tomato/evidence/vm9_native_171_shared_reader_release_dynamic_20261121.json)。

2026-11-22：共享读锁释放后的同一原生 continuation 已完成八次 callback：
`+0x32a444 → +0x26c858 → +0x26c9d0 → +0x32a4fc → +0x257804 →
+0x257880 → +0x248344 → +0x26c858`。该实际顺序由原版 VM 调度确定，
没有套用既有独立 second-VM fixture 的下一目标。reader count 再次 `0→1→0`，
两次 getter 的 X0 均为零；六种 wrapper 字节、32 字节 descriptor 观察窗、
目标参数、输出及相邻 padding、SP/X19-X29 恢复均受到 verifier 约束。
该段记录 8566 个指令观察点，包含最终尚未执行的 `+0x16aa4c` 返回边界；
trace/code 摘要和八次调用/返回索引已冻结。新增 48、1 字节的两次 malloc，
没有 free、explicit service、JNI（含 late JNI）、Java dispatch 或 libc/main-image
SVC 增量。冻结 capture、113 项篡改拒绝及三种错误 CLI 调用检查通过；独立
fresh ELF/Bionic replay 与冻结 JSON 完全一致，649 个 Python 文件编译、公共
扫描及 diff 空白检查通过。
最后一个 scope 的 cleanup、后续 VM/suffix 返回、完整 signer、普通 Cronet 六头、
Android 和线上验收仍未覆盖；仍为单一合成 class0 control，原生快照未作为
Python 模型输入。见
[后续八次 callback 证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_reader_callbacks_dynamic_20261122.json)。

2026-11-22：在前八次 callback 的调用记录、trace/code 摘要及分配前缀完全一致后，
同一 CPU 继续完成 16 次 callback：先退出上一边界留下的 scope，再完成七组
scope 进入/退出，并执行一次 `+0x2633a4` getter。getter 的 X0=0，同时 16 字节
输出写入两个非零 word；未据此提升为实际业务值或完整构造来源。VM 调用游标从
`+0x1070a4` 推进到 `+0x10766c`，记录 18689 个指令观察点，包含最终未执行的
`+0x16aa4c` 返回边界。全部调用恢复 SP/X19-X29；scope 的选中 mutex 状态/owner
按 `0x4000/0 → 0x4001/137 → 0x4000/0` 配对，scope padding、表项其他字节和
2048 字节 diagnostic table 保持预期。allocator（含完整事件序列）、explicit
service、JNI（含 late JNI）、Java dispatch、libc/main-image SVC 账本无增量。
冻结 capture、207 项篡改拒绝和三种错误 CLI 调用通过；独立 fresh ELF/Bionic
replay 与冻结 JSON 完全一致。650 个 Python 文件编译、公共扫描和 diff 检查通过。
该观察 scope 在最终停点已关闭；后续 VM、suffix 返回、完整 signer、普通 Cronet
六头、Android 与线上验收仍未覆盖。继续使用单一合成 class0 control，原生快照
未作为 Python 模型输入。见
[后续 scope 配对证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_reader_scope_cycles_dynamic_20261122.json)。

2026-11-22：从已关闭的 scope-cycle 边界继续，原版 VM 的 32 次后续 callback
完整返回，游标从 `+0x10769c` 推进到 `+0x108bb8`。观察到 guard 获取/释放、
格式化、五次复制、StringObject 构造/析构和配置读取。十种 wrapper 的代码字节、
descriptor、目标参数、输出字段及 padding、调用/返回索引均绑定；每次返回恢复
SP/X19-X29，reader count 为 0。新增段包含 45352 个指令观察点，最后停在
`+0x16aa4c` 恢复指令执行前。malloc 增加 12 次、free 增加 7 次，完整新增
分配/释放事件受摘要约束；explicit service 仅析构注册增加 1 次。
Java-dispatch 入口观察到一次 `0x01000011` 调用，沿用既有显式 NULL-result
provider，未执行真实 ART/JVM；early/late JNI、libc/main-image SVC 账本无增量。
五次 memcpy 的长度为 16/16/16/48/192 字节，源/目标摘要及源字节保留通过；
该导入由既有内存 provider 处理，不计作 native Bionic memcpy body 验证。
冻结 capture、350 项篡改拒绝和三种错误 CLI 参数检查通过；独立 fresh ELF/Bionic
replay 与冻结 JSON 逐字段一致。651 个 Python 文件编译、公共扫描及 diff 空白
检查通过。未新增 provider，原生快照未作为 Python 模型输入；单一合成 class0
control、完整业务/heap 等价、suffix 返回、完整 signer、普通 Cronet 六头、Android
及线上验收的限制均保留。见
[后续配置读取与清理证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_scope_configuration_dynamic_20261122.json)。

2026-11-22：从配置阶段的 `+0x16aa4c` 继续，同一原生执行完成 26 次后续
callback，随后在 `+0x288648 blr x8` 前停止。新增段有 28561 个指令观察点，
包含未执行的最终 BLR；实际 VM 调用游标为 `+0x108bdc..+0x10963c`。
七种 wrapper 字节、32 字节 descriptor、目标参数、输出与 padding、调用/
返回索引受约束，26 次返回均恢复 SP/X19-X29。两组共享读锁完成 `0→1→0`，
接收对象其余字节保留。原版时间 helper 将既有显式 clock provider 的
timespec 转换为微秒、毫秒、无符号秒 `1791023800`，中间值已核对。
malloc/free 各增加 5 次，新增分配大小为 `33/33/33/33/48`；explicit service
仅 clock 增加 1 次，JNI、late JNI、Java dispatch、libc/main-image SVC
账本不变。上一配置段的 callback、指令/代码摘要、PC 窗与完整新增分配
事件必须逐项匹配冻结证据后才允许进入新段。

末次 VM 调用选择 `+0x28863c` wrapper，但当前合成 class0 control 的
descriptor 首字与 X8 均为零。前三条 wrapper 指令执行后，保存的 caller
frame、`SP-16`、X0/X19 与 descriptor 关系、descriptor 保留均核对；在
第四条 BLR 执行前沿用既有拒绝策略停止。未执行回调目标、`+0x28864c`
结果写入或回调返回，未为 NULL 填造目标。早期独立 second-VM fixture 在
同一字节码游标通过 ELF ABS64 元数据绑定过 getpid/getppid（既有报告
6.185 节）；这是追踪当前 descriptor 首字来源的线索，不能直接替代本次
执行的导入来源证据，也不能据此宣称真实 Android app 存在空回调或崩溃。
冻结 capture、254 项篡改拒绝、三种错误 CLI 参数与冻结证据覆盖拒绝通过。
独立 fresh ELF/Bionic replay 与冻结 JSON 逐字段一致，652 个 Python 文件
编译、包含新增证据的公共扫描及 diff 空白检查通过。
未新增 provider，未将原生快照输入 Python 模型；physical PAC、当前 suffix
返回、完整 signer、普通 Cronet 六头、Android 与线上验收仍未验证。见
[配置后回调边界证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_configuration_callback_boundary_dynamic_20261122.json)。

2026-11-22：已将上一 NULL 回调现场绑定到当前执行的 getpid 导入来源。
原 ELF `.rela.dyn` 的符号 20、ABS64 类型 257、零 addend 将 `+0x3833b0`
指向匹配 Bionic 的 getpid `+0x1fe6c`。原版 VM 在字节码 `+0x109628` 经
`+0x16f96c` 读取该槽，`+0x16f974` 写入虚拟寄存器 1；字节码 `+0x10962c`
经 `+0x171240` 读取同一寄存器，再由 `+0x171268` 写入 descriptor 首字。
后一个双字节码操作的现场游标已前进到 `+0x109630`；verifier 分别记录
逻辑字节码起点与现场游标，避免漏记写入。两次读取/两次写入的指令字节、
地址、寄存器值与观察索引均受约束。

本次 control 在先前 26 次回调返回后，仅绑定该八字节 ABS64 槽；相邻
getppid 槽仍为零，公共 ELF loader 保持原样。descriptor 完全由原版 VM
构造。此前 26 个 callback 记录与直到旧间接调用前的 28561 个指令观察点、
代码摘要均与冻结前缀相同，末次 descriptor 仅解析后的函数首字不同。
匹配 Bionic getpid 读取零 PID 缓存后走 libc `+0x6b030` 的 syscall 172，
使用明确的合成返回值 `919`。原版 wrapper 将 W0 写入 descriptor+8，
`+12` 起的 padding 与其余字节保留，SP/X19-X29 恢复后回到 `+0x16aa4c`，
停在恢复指令执行之前。新增回调段共 16 个观察点，包含该未执行的最终
VM 边界；观察的 48 字节 TLS 与零 PID 缓存保留。分配、继承的 service、
JNI 与 SVC 账本不变，新增的一次 libc SVC 172 在独立账本明确记录；
不代表总 SVC 数不变，也没有读取宿主 PID。

独立 fresh ELF/Bionic replay 与冻结 JSON 逐字段一致；三种错误 CLI 参数、
冻结证据覆盖拒绝、653 个 Python 文件编译、包含新增证据的公共扫描和
diff 空白检查通过。

冻结 capture 和 52 项篡改拒绝通过；独立组件的原始 wrapper/Bionic 冷
getpid 路径与 16 点 continuation 检查通过。未将原生快照输入 Python 模型。
getppid、完整动态链接、后续 VM/suffix 返回、完整 signer、普通 Cronet 六头、
Android、physical PAC 与线上验收仍未验证。见
[getpid 导入与返回证据](../platforms/bytedance/tomato/evidence/vm9_native_171_getpid_import_return_dynamic_20261122.json)。

2026-11-22：从 getpid 的 `+0x16aa4c` 返回边界续跑，十二次后续 callback
返回后，确认下一空回调来自 getppid 的 ABS64 槽 `+0x3833b8`。ELF
`.rela.dyn` 符号 59、类型 257、零 addend 绑定匹配 Bionic `+0x6a36c`。
新 control 在核对 getpid 前缀的指令路径、trace/code 摘要、binding、两次
读取/两次写入、syscall 172 和返回字段后，只绑定 getppid；已有 getpid
绑定保持不变。原版 VM 在字节码 `+0x109b2c` 读取该导入，经虚拟寄存器
1，由逻辑字节码 `+0x109b30` 写入 descriptor，现场游标为 `+0x109b34`。
这条当前执行的来源链受到指令字节、地址、值与观察索引约束，未直接
改写 descriptor，也未改公共 loader。

新增段完整返回十三次 callback，包含两组 reader `0→1→0` 与四组
diagnostic entry/exit；每次调用核对 wrapper、descriptor 参数、输出及
padding 和 SP/X19-X29 恢复。getppid 原生主体执行 libc `+0x6a370` 的
syscall 173，使用显式合成 parent PID `17`；原版 wrapper 将先前测试
PID `919` 的四字节结果字段改为 `17`，相邻 padding 保留。该段共 13291
个指令观察点，包含最终未执行的 `+0x16aa4c` 恢复指令；reader count 为 0。
新增 48 字节 malloc 一次、无 free，新增分配事件受精确约束。继承的
service/JNI/SVC 账本不变，syscall 172 与新增的 173 分别入账；未读取
宿主进程信息，未把原生快照输入 Python 模型。

冻结 capture、143 项篡改拒绝、三种错误 CLI 参数与冻结证据覆盖拒绝通过。
独立 fresh ELF/Bionic replay 与冻结 JSON 逐字段一致；654 个 Python 文件
编译、包含新增证据的公共扫描与 diff 空白检查通过。本次仍覆盖一个合成
class0 control。后续 VM/suffix 返回、完整 signer、
普通 Cronet 六头、Android、physical PAC 和线上验收仍未验证。见
[getppid 导入与返回证据](../platforms/bytedance/tomato/evidence/vm9_native_171_getppid_import_return_dynamic_20261122.json)。

2026-11-22：从 getppid 返回边界继续，原版 VM 在游标 `+0x109b60` 调用
`+0x28876c -> +0x204f58`。当前 cold cache `+0x3da090` 从零变为合成
TPIDR_EL0 值 `0x7000a000`；原版 MRS 和 `+0x205020` 八字节 store 实际
执行，相邻八字节保留。wrapper 将完整 X64 写入 descriptor+8，输出之外
的 descriptor 字节、SP 与 X19-X29 均核对。原版 `+0x20513c` helper 两次
将 LR 增加 12/20 字节，分别到 `+0x204f88/+0x20501c`；应被跳过的伪造
栈指令没有执行。getppid 前缀的 13 个 callback、指令/code 摘要、binding、
descriptor 来源、syscall 172/173 及新增分配事件必须先匹配冻结证据。

新增段含 2269 个指令观察点，停在下一次 `+0x16aa48 blr x8` 执行前，
该时刻 VM 游标为 `+0x109bbc`，wrapper 为 `+0x288788`，目标为 JNI
environment acquisition `+0x26edc4`。descriptor 和 wrapper 字节已绑定，
16 字节输出 pair 已映射；目标参数只按 wrapper 静态解释，未宣称动态
调用成立。该 VM call、wrapper、目标主体与 JNI provider 均未执行。
分配、service、JNI、SVC 及显式 syscall 172/173 账本无增量；未新增
provider 或导入绑定，未把原生快照作为 Python 模型输入。

冻结 capture 与 46 项篡改拒绝通过；独立 fresh 原生 fixture 也核对了
helper 的 LR 调整、跳过路径、cold cache 与 X64 结果。单一合成 class0
control、后续 JNI 获取、VM/suffix 返回、完整 signer、普通 Cronet 六头、
Android、physical PAC 与线上验收的限制保留。见
[线程指针与 JNI 前边界证据](../platforms/bytedance/tomato/evidence/vm9_native_171_thread_pointer_before_jni_dynamic_20261122.json)。

本阶段独立 fresh ELF/Bionic replay 与冻结 JSON 逐字段一致。655 个 Python
文件编译、包含新增证据的公共扫描、三种错误 CLI 参数、冻结证据覆盖拒绝与
diff 空白检查通过。

2026-11-22：从线程指针阶段的 JNI 调用前边界继续，先核对前缀的 2269 点
trace/code 摘要、getppid receipt、线程指针 callback、cache store、helper
返回和未执行 JNI descriptor。原版 VM BLR 与 `+0x288788` 三条 tail wrapper
指令执行；两次八字节 descriptor 读取与实际目标入口参数 `X0=0x7004d1d8`
均核对。沿用现有 `verify_vm9_signer_objects.native` 的 acquisition provider：
它把合成环境 `0x70007800` 写到输出 pair 前八字节，返回 X0=0 并转向 LR。
原生 `+0x26edc4` 主体未执行，也没有真实 ART/JVM；入口 hook 观察点不能
作为主体执行证据。输出 pair 后八字节仍为 `0xffffff2300000000`，未将它
解释为有效 TLS owner。descriptor、SP 和 X19-X29 保持原值。

该段共 1887 个观察点，含共享起始 BLR、被 provider 替代的目标入口和最后
未执行的 VM BLR。保存完整 PC 路径与 observed code，离线重新构造 trace
摘要。下一游标 `+0x109c44` 选择 `+0x288794 -> +0x282b84`，descriptor
`0x7004caf8`；该调用未执行，下一 X0 只作静态解释。线程 cache 和输出 pair
在下一边界仍保留；无新增 allocation，继承的 service、JNI、SVC、显式
syscall 172/173 账本不变，本次 acquisition provider 单独入账。未新增
provider、导入绑定或原生快照驱动的 Python 语义模型。

8 项独立原版 wrapper/provider 对照覆盖两基址、跨页 pair、零和非零环境值，
核对完整 payload 内存及后八字节保留。本次仍是合成 class0 control，原生
acquisition、后续 VM/suffix 返回、完整 signer、普通 Cronet 六头、Android、
physical PAC 与线上验收仍未验证。见
[JNI provider 返回证据](../platforms/bytedance/tomato/evidence/vm9_native_171_jni_provider_return_dynamic_20261122.json)。

冻结 capture、48 项篡改拒绝和独立 fresh ELF/Bionic replay 通过，重放与冻结
JSON 逐字段一致。656 个 Python 文件编译、公共扫描、三种错误 CLI 参数、
冻结覆盖拒绝（证据 hash 不变）和 diff 空白检查通过。

2026-11-22：从 JNI provider 返回阶段的调用前边界继续，先核对其 1887 点
完整 observation path、code/trace 摘要、wrapper 两次读取、provider event
和下一 descriptor。原版 `+0x288794 -> +0x282b84` 执行，receiver 为
`0x136f3000`，在 +0x98 取出 owner `0x136d38d0`，scope 位于调用前
SP-0x50。匹配 Bionic 的原版 pthread_mutex_lock/unlock 主体执行；原版
两次 16 位 atomic store 使 `owner+8` 从 `0→1→0`，观察的全部 16 字节
最终恢复。`+0x282bc4` 的八字节读取发生在 mutex state=1 时；原版
`+0x15f778` 从 scope+8 读取保存的 owner 后解锁。

当前字段和返回结果为零，wrapper 在 `+0x2887a4` 将完整 X64 写入
`descriptor+16`，相邻字节、scope padding、SP 和 X19-X29 均核对。
callback 在观察点 88 返回；本段 1804 点在下一 VM BLR 前停止，实际
游标 `+0x109de8` 选择 `+0x2885d0 -> +0x248344` 字符串构造，descriptor
为 `0x7004ccc0`。该调用、wrapper、目标均未执行；下一参数只作静态解释。
无新增分配，继承的 service、JNI、SVC 与显式 syscall 172/173 账本不变，
本次两项 mutex call/body entry 及两次 store 单独记录。未新增 provider、
导入绑定或原生快照驱动的 Python 语义模型。

8 项独立原版代码对照覆盖两基址、高 64 位结果、value/mutex 别名，以及
mutex 改变 receiver+0x98 时仍使用保存 owner 解锁；核对持锁读取、完整结果、
padding 和寄存器恢复。前缀 JNI acquisition 仍为显式合成 provider，原生
获取主体、真实 JVM、后续 VM/suffix 返回、完整 signer、普通 Cronet 六头、
Android、physical PAC 和线上验收仍未验证。见
[加锁指针返回证据](../platforms/bytedance/tomato/evidence/vm9_native_171_locked_pointer_return_dynamic_20261122.json)。

冻结 capture、54 项篡改拒绝、无参数离线校验与独立 fresh ELF/Bionic replay
通过，重放与冻结 JSON 逐字段一致。657 个 Python 文件编译、公共扫描、
三种错误 CLI 参数、冻结覆盖拒绝（证据 hash 不变）和 diff 空白检查通过。

2026-11-22：从原版加锁 getter 后的字符串构造边界继续，先核对其 1804 点
完整路径、code/trace 摘要、原生 lock/unlock、持锁读取、scope owner 读取、
两次 mutex store 与下一 descriptor。原版 `+0x2885d0 -> +0x248344` 执行，
实际参数为 object `0x7004d1d8`、source `0x126a12f0`。输入长 32 字节，
原版构造器写入 vtable、capacity=33、length=32；匹配 Bionic 的 malloc
入口执行并返回 `0x136d4020`，原版八字节 store 写入 payload pointer。
继承的 strlen/memcpy 是显式 host provider，未宣称执行其 Bionic 主体；
memcpy 复制包含结尾 NUL 的 33 字节，after-write observer 的时序单独记录。

callback 在第 157 个观察点返回，源和 payload 的含 NUL 摘要一致，object
之后八字节、descriptor、SP 与 X19-X29 保留。新增段共 771 点，在游标
`+0x109e08` 的 VM BLR 前停止；下一 `+0x2887b0 -> +0x256b84` 树指针查询
尚未执行，receiver/query 参数仅作静态解释。新增一次 33 字节分配，原因位置
`+0x248388`；malloc 计数增一，free/GC/flush 与继承的 service、JNI、SVC、
显式 syscall 172/173 账本不变。未新增 provider、导入绑定或原生快照驱动
的 Python 语义模型。

12 项独立原版代码对照覆盖两基址、空字符串、NULL source、分配失败、跨页
object 和 embedded NUL，核对完整 payload 内存、padding 与寄存器恢复；
独立用例的合成 allocator 已明确标注。前缀 JNI acquisition 仍为合成
provider；原生获取主体、真实 JVM、后续 VM/suffix 返回、完整 signer、
普通 Cronet 六头、Android、physical PAC 和线上验收仍未验证。见
[字符串构造返回证据](../platforms/bytedance/tomato/evidence/vm9_native_171_string_constructor_return_dynamic_20261122.json)。

冻结 capture、53 项篡改拒绝、默认离线校验和独立 fresh ELF/Bionic replay
通过，重放与冻结 JSON 逐字段一致。658 个 Python 文件编译、公共扫描、
三种错误 CLI 参数、冻结覆盖拒绝（证据 hash 不变）和 diff 空白检查通过。

2026-11-22：从字符串构造返回后的树查询边界继续，先核对前缀 771 点完整
路径、code/trace 摘要、原版对象写入、Bionic 33 字节分配和显式 strlen/
memcpy provider。原版 `+0x2887b0 -> +0x256b84` 接收 receiver `0x136e0000`
和 query `0x7004d1d8`，在 shared-reader 保护下调用 `+0x25c168` 查找。
当前 lookup 返回 NULL，走原版零结果分支，未执行 found-value X64 load；
没有把未执行分支写成当前 control 的动态结果。

reader count 经 `0→1→0` 恢复，read-mode flag 原值为 1，原版 store 再写 1。
四次匹配 Bionic 的原版 mutex 调用及四次 16 位 atomic store 保护计数更新；
查找期间逻辑 reader 保持活动，mutex 已释放。scope 从保存的 reader 指针
释放后，wrapper 在 `+0x2887c4` 把完整八字节零写入 descriptor+24。query
对象/payload、树 header、reader 相邻字节、scope padding、SP 和 X19-X29
均核对，callback 在第 323 个观察点返回。

新增段共 987 点，在下一 VM BLR 前停止；游标 `+0x109e30` 选择
`+0x2884cc -> +0x2484b8` 字符串析构，参数只作静态解释，该调用、wrapper
及目标均未执行。分配、service、JNI、SVC 与显式 syscall 172/173 账本无
增量，新增 reader/mutex/store 事件另行记录。未新增 provider、导入绑定或
原生快照驱动的 Python 语义模型。

16 项独立原版代码对照覆盖两基址、空/缺失查询、NULL value、零/高 X64、
既有 readers、reader-count/value 别名与跨页 value，核对 reader 活动期间
读取、释放之后写回。前缀合成 JNI acquisition、真实 JVM、后续 VM/suffix
返回、完整 signer、普通 Cronet 六头、Android、physical PAC 和线上验收
的限制保留。见
[树指针返回证据](../platforms/bytedance/tomato/evidence/vm9_native_171_tree_pointer_return_dynamic_20261122.json)。

冻结 capture、58 项篡改拒绝、默认离线校验与独立 fresh ELF/Bionic replay
通过，重放与冻结 JSON 逐字段一致。659 个 Python 文件编译、公共扫描、
三种错误 CLI 参数、冻结覆盖拒绝（证据 hash 不变）和 diff 空白检查通过。

2026-11-22：从树查询返回后的字符串析构边界继续，先核对前缀 987 点完整
路径、code/trace 摘要、NULL lookup、reader/mutex 写入、scope 释放及下一
描述符。原版 `+0x2884cc -> +0x2484b8` 接收 `0x7004d1d8`，确认对象仍
持有此前 malloc(33) 返回的 `0x136d4020`，payload 摘要也与原构造记录一致。
继承的 free 导入路由进入匹配 Bionic 原版入口 `+0x1bac0`，返回后新增一次
free 账本事件。原版指令重写 vtable、清零 payload 指针，再由 D0 写入 ELF
空描述符的原始八字节 `0000000023ffffff`；未把该 opaque 状态解释成普通
零长度字符串。对象相邻字节、descriptor、SP 与 X19-X29 保留。

callback 在观察点 154 返回；void 析构器的 X0 只记录现场值，不解释为成功
状态。本段共 2374 点，在游标 `+0x109ea8` 的下一 VM BLR 前停止，选择
`+0x2884cc -> +0x2481ac` 默认 StringObject 构造，下一参数只作静态解释。
该调用、wrapper 和目标主体均未执行。free 计数增一，malloc/GC/flush、
继承的 service、JNI、SVC 与显式 syscall 172/173 账本不变。未新增 provider、
导入绑定或原生快照驱动的 Python 语义模型。

12 项独立原版代码对照覆盖两基址、NULL payload、跨页 object、free 期间
修改对象、非默认空描述符及 payload/object 别名，核对完整 guest payload
与寄存器恢复；独立用例的合成 free observer 已单独声明。前缀合成 JNI
acquisition、真实 JVM、后续 VM/suffix 返回、完整 signer、普通 Cronet 六头、
Android、physical PAC 和线上验收的限制保留。见
[字符串析构返回证据](../platforms/bytedance/tomato/evidence/vm9_native_171_string_destructor_return_dynamic_20261122.json)。

冻结 capture、49 项篡改拒绝、默认离线校验与独立 fresh ELF/Bionic replay
通过，重放与冻结 JSON 逐字段一致。660 个 Python 文件编译、公共扫描、
三种错误 CLI 参数、冻结覆盖拒绝（证据 hash 不变）和 diff 空白检查通过。

2026-11-22：从析构返回边界继续，先核对前缀 2374 点完整路径、code/trace
摘要、原版 free、payload 指针清零和 ELF 原始描述符恢复。原版
`+0x2884cc -> +0x2481ac` 默认构造接收对象 `0x7004d118`，先写 vtable 与
ELF 初始描述符 `0800000000000000`，再沿继承的 malloc 导入路由进入匹配
Bionic 原版主体。malloc(8) 返回 `0x136d82c0`，原版八字节 store 写入指针，
单字节 store 写入 NUL，其余七字节保留。首字节原本即为零，写入事实仍由
原版指令轨迹与 store observer 核对，没有仅凭相同内存内容推断写入。

callback 在观察点 148 返回，X0 保留分配结果，不另解释为成功状态；对象
相邻八字节、descriptor、SP 与 X19-X29 保留。新增段共 804 点，在游标
`+0x109ecc` 的下一 VM BLR 前停止；下一次仍选择同一默认构造器，对象为
`0x7004d130`。下一参数仅作静态解释，该次调用尚未执行。malloc 计数增一，
free/GC/flush 与继承的 service、JNI、SVC、显式 syscall 172/173 账本不变。
未新增 provider、导入绑定或原生快照驱动的 Python 语义模型。

18 项独立原版代码对照覆盖两基址、分配失败、跨页 object/payload、
descriptor/object/payload 别名与自定义初始描述符，核对声明的 0xa000 字节
guest payload 范围、写入顺序/宽度与寄存器恢复；该内存比较不含原生栈和
合成线程指针区域。失败分支只清零 32 位 capacity，保留自定义
length；对照使用的合成 malloc provider 单独声明。前缀合成 JNI acquisition、
真实 JVM、后续 VM/suffix 返回、完整 signer、普通 Cronet 六头、Android、
physical PAC 和线上验收的限制保留。见
[默认字符串构造返回证据](../platforms/bytedance/tomato/evidence/vm9_native_171_default_string_constructor_return_dynamic_20261122.json)。

冻结 capture、56 项篡改拒绝、默认离线校验与独立 fresh ELF/Bionic replay
通过，重放与冻结 JSON 逐字段一致。661 个 Python 文件编译、公共扫描、
三种错误 CLI 参数、冻结覆盖拒绝（证据 hash 不变）和 diff 空白检查通过。

2026-11-22：从 `+0x109ecc` 的第二次默认字符串构造继续，先核对前缀
804 点完整路径、code/trace 摘要、原版 malloc 事件、对象写入及下一描述符。
复用已冻结 owner 的 read/store/return 观察逻辑，原版
`+0x2884cc -> +0x2481ac` 再次执行，目标对象为 `0x7004d130`。匹配 Bionic
malloc(8) 返回 `0x136d82d0`；原版指令写 vtable、初始描述符、payload
指针与单字节 NUL。分配返回时八字节原本均为零，单字节写入仍单独记录；
没有把该现场描述成构造器清零整个分配区。相邻字节、descriptor、SP 与
X19-X29 保留，X0 只记录分配结果。

首对象 `0x7004d118` 的 24 字节有效区域及其 `0x136d82c0` 的八字节
payload，在第二段开始、返回和停止时均与前证据一致；新段持续拒绝任何
覆盖这两个区域的写入。该对象的后继对象已进入初始化，保护范围按有效
对象宽度明确记录。

新段同为 804 点，callback 在观察点 148 返回。游标 `+0x109ef0` 选择
第三次默认构造，对象 `0x7004d148`；下一参数仅作静态解释，该次调用
尚未执行。malloc 计数从 580 增至 581；free/GC/flush、继承的 service、
JNI、SVC 与显式 syscall 172/173 账本不变。未新增 provider、导入绑定或
原生快照驱动的 Python 语义模型。

22 项独立原版代码对照包含继承的 18 项 fresh 用例，以及两基址上的四项
相邻首对象保护/第二次分配失败检查；合成 malloc provider 单独声明。
内存比较覆盖声明的 0xa000 字节 guest payload，不含原生栈与合成线程
指针区域。前缀合成 JNI acquisition、真实 JVM、后续 VM/suffix 返回、
完整 signer、普通 Cronet 六头、Android、physical PAC 和线上验收的限制
保留。见
[第二次默认字符串构造返回证据](../platforms/bytedance/tomato/evidence/vm9_native_171_second_default_string_constructor_return_dynamic_20261122.json)。

冻结 capture、65 项篡改拒绝、默认离线校验与独立 fresh ELF/Bionic replay
通过，重放与冻结 JSON 逐字段一致。662 个 Python 文件编译、公共扫描、
三种错误 CLI 参数、冻结覆盖拒绝（证据 hash 不变）和 diff 空白检查通过。

2026-11-22：从 `+0x109ef0` 的第三次默认字符串构造继续，先核对前缀
804 点路径、code/trace 摘要、原版分配、对象写入、首对象保护记录与下一
descriptor。复用冻结 owner 的 read/store/return 观察逻辑，原版
`+0x2884cc -> +0x2481ac` 接收 `0x7004d148`，匹配 Bionic malloc(8) 返回
`0x136d82d8`。vtable、初始描述符、payload 指针和单字节 NUL 写入均记录；
分配返回时八字节已为零，未把现场解释成构造器清零整个分配区。callback
在观察点 148 返回，object 相邻字节、descriptor、SP 与 X19-X29 保留，
X0 只记录分配结果。

前两个对象 `0x7004d118`、`0x7004d130` 的各 24 字节有效区域，以及
`0x136d82c0`、`0x136d82d0` 的各八字节 payload，在新段开始、返回和停止
时均与前证据一致。整个新段持续拒绝覆盖这四个范围的写入。旧阶段观察
状态在完成原样核对后退役，当前构造的读取、写入和返回观察复用冻结实现。

新增段共 3232 点，在游标 `+0x10a178` 的下一 VM BLR 前停止；下一调用
切换为 `+0x2885d0 -> +0x248344` 带 source 参数的构造器。下一 descriptor
为 `0x7004ccc0`，X0=`0x7004d1d8`、X1=`0x126a1330` 只作静态解释；
该次调用、wrapper 和目标均未执行，16 字节 wrapper 与 156 字节原版
constructor 另行固定。malloc 计数从 581 增至 582，free/GC/flush、继承
service、JNI、SVC 与显式 syscall 172/173 账本不变。未新增 provider、
导入绑定或原生快照驱动的 Python 语义模型。

26 项独立原版代码对照包含继承的 22 项 fresh 用例和两基址上的四项
双对象保护/分配失败检查；合成 malloc provider 单独声明。内存比较覆盖
声明的 0xa000 字节 guest payload，不含原生栈与合成线程指针区域。
前缀合成 JNI acquisition、真实 JVM、后续 VM/suffix 返回、完整 signer、
普通 Cronet 六头、Android、physical PAC 和线上验收的限制保留。见
[第三次默认字符串构造返回证据](../platforms/bytedance/tomato/evidence/vm9_native_171_third_default_string_constructor_return_dynamic_20261122.json)。

冻结 capture、73 项篡改拒绝、默认离线校验与独立 fresh ELF/Bionic replay
通过，重放与冻结 JSON 逐字段一致。663 个 Python 文件编译、公共扫描、
三种错误 CLI 参数、冻结覆盖拒绝（证据 hash 不变）和 diff 空白检查通过。

2026-11-22：从 `+0x10a178` 的带 source 参数构造继续，先核对前缀 3232
点路径、code/trace 摘要、原版分配、对象写入、前两对象保护记录及下一
descriptor。原版 `+0x2885d0 -> +0x248344` 接收对象 `0x7004d1d8` 与
source `0x126a1330`，NUL 前长度为 32。匹配 Bionic malloc(33) 返回
`0x136d4020`，复用此前释放地址；分配返回时的 33 字节摘要仍为旧 payload
摘要。继承的 host memcpy 复制含 NUL 的新源，after-write observer 记录
新 source/payload 摘要一致；原版 Bionic strlen/memcpy 主体仍未执行。

复用冻结 source-constructor owner 的对象写入、服务、copy-effect 与返回
观察逻辑。vtable、capacity=33、length=32、payload 指针四次 store、
对象相邻八字节、source、SP 与 X19-X29 均核对；新增完整 48 字节
descriptor 写保护及返回比较，覆盖 `0x7004ccc0` 全块。前三个对象各 24
字节有效区域和各八字节 payload，在开始、返回与停止时均与前证据一致；
整个新段持续拒绝覆盖这六个范围的写入。未向 Python 语义模型提供原生
内存快照，也未新增 provider 或导入绑定。

callback 在观察点 157 返回，新段共 783 点，在游标 `+0x10a198` 的下一
VM BLR 前停止。下一选择 `+0x28874c -> +0x256a18` u32 树查询，descriptor
为 `0x7004cb30`；receiver=`0x136e0000`、query=`0x7004d1d8` 仅作静态
解释，该次调用尚未执行。32 字节 wrapper 与 152 字节 getter 范围另行
固定。malloc 从 582 增至 583；free/GC/flush、继承 service、JNI、SVC、
显式 syscall 172/173 与 late-JNI/Java-dispatch 账本不变。

16 项独立原版代码对照包含原带参构造 owner 的 12 项 fresh 用例和两基址
上的四项三对象保护/分配失败检查；合成 malloc 及 host strlen/memcpy 边界
均明确声明。内存比较限于声明的 0xa000 字节 guest payload，不含原生栈和
合成线程指针区域。前缀合成 JNI acquisition、真实 JVM、后续 VM/suffix
返回、完整 signer、普通 Cronet 六头、Android、physical PAC 和线上验收
的限制保留。见
[默认构造后带参字符串构造返回证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_defaults_string_constructor_return_dynamic_20261122.json)。

冻结 capture、68 项篡改拒绝、默认离线校验与独立 fresh ELF/Bionic replay
通过，重放与冻结 JSON 逐字段一致。664 个 Python 文件编译、公共扫描、
三种错误 CLI 参数、冻结覆盖拒绝（证据 hash 不变）和 diff 空白检查通过。

2026-11-22：从 `+0x10a198` 的 u32 树查询继续，先核对前缀 783 点路径、
code/trace 摘要、原版对象写入、显式 host strlen/memcpy 效果、完整
descriptor 与三对象保护记录。原版 `+0x28874c -> +0x256a18` 接收
receiver=`0x136e0000`、query=`0x7004d1d8`，在 receiver+8 的配置树中查找。
当前 lookup 返回 NULL，原版 getter 选择 `0xa985f`，未执行 found-value
W32 load；没有将该结果解释成空树或声称读取了 found 分支。

reader count 经 `0→1→0` 恢复，既有 read-mode flag 再写 1。四次匹配
Bionic 的原版 mutex 调用保护 count 更新；查找时逻辑 reader 活动，mutex
已释放。scope 的 vtable/reader/status 写入、释放期间 retained-reader
读取与 mutex 半字写入分别记录。观察点 513 完成 reader 释放，523 才在
descriptor+24 写入四字节 W0，保留其后高四字节与其余 padding。低字原本
即为 `0xa985f`，store 事实仍由原版指令及写事件单独确认。

query 的 24 字节有效对象和含 NUL 的 33 字节 payload，以及前三个对象
各 24 字节与各八字节 payload，在新段持续写保护下保持不变。返回时还
核对 query 相邻字节、40 字节 tree header、0x98 字节 reader、scope
padding、SP 和 X19-X29。callback 在观察点 526 返回，新段共 1190 点。
游标 `+0x10a1c0` 的下一次 query 析构 `+0x2884cc -> +0x2484b8` 尚未
执行，X0=`0x7004d1d8` 仅作静态解释。

新段只到达继承的 mutex PLT 路由，原版对应 Bionic 主体已观察。allocator、
继承 service、JNI、SVC、显式 syscall 172/173 与 late-JNI/Java-dispatch
账本不变；未新增 provider、导入绑定或原生快照驱动的 Python 语义模型。
24 项独立原版代码对照覆盖两基址、NULL lookup/value、零/最大/高位 W32、
既有 readers、跨页 value、packed output 别名与 reader-count/scope 字段
别名，核对 reader 活动期间四字节读取、释放后写回及 padding 保留。
声明的 0xa000 字节 guest payload 与额外 24 字节 scope 完整比较，其他
原生栈和合成线程指针区域不在比较范围。前缀合成 JNI acquisition、真实
JVM、后续 VM/suffix 返回、完整 signer、普通 Cronet 六头、Android、
physical PAC 和线上验收的限制保留。见
[默认构造后 u32 树查询证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_defaults_u32_lookup_return_dynamic_20261122.json)。

冻结 capture、24 项独立原版代码对照、74 项篡改拒绝、默认离线校验与
独立 fresh ELF/Bionic replay 通过，重放与冻结 JSON 逐字段一致。665 个
Python 文件编译、公共扫描、三种错误 CLI 参数、冻结覆盖拒绝（证据 hash
不变）、源码指纹匹配与空白检查通过。



2026-11-22：从 `+0x10a1c0` 的 query 析构继续，先逐项重验冻结 u32
lookup 的 1190 点路径、code/trace 摘要、reader 读写、四次匹配 Bionic
mutex 调用、W32 descriptor 写入及四个字符串保护记录。原版
`+0x2884cc -> +0x2484b8` 接收对象 `0x7004d1d8`，释放原 33 字节
payload `0x136d4020`。观察点 15 进入继承的 free PLT，16 进入匹配
Bionic free，147 返回；allocator ledger 仅新增一次 free，计数变为
268，其余 malloc/gc/flush 不变。

三次原版八字节写入依次恢复 vtable、在 free 返回后清零指针，并从
ELF `+0x6e208` 恢复空描述符。两次原版读取、三个 store、query 相邻
八字节、完整 48 字节当前 descriptor、SP 与 X19-X29 均核对；此前
u32 结果的完整 48 字节 descriptor 在析构返回前保持不变。前三个默认
字符串的各 24 字节对象及各八字节 payload 在本段持续写保护下保持
完整，直到下一调用边界。void 析构返回的 X0 仅记录为附带寄存器值。

callback 在观察点 154 返回，新段共 734 点。下一次 VM 调用停在
`+0x10a1e0`，选择 `+0x2886b0 -> +0x25bd8c`；尚未执行的包装器保留
X0=`0x7004cbe8` descriptor，并将输出对象 `0x7004d178` 放入 X8。
完整 20 字节 wrapper 与目标入口 16 字节已固定，未执行该调用。

复用既有析构 owner 的 12 项独立原版代码对照，覆盖两基址、NULL
payload、跨页对象、free 时改写对象、定制空描述符及 payload/object
别名，完整比较声明的 0xa000 字节 guest payload，明确使用合成 free
observer。其他原生栈和合成线程指针区域不在比较范围。主路径只到达
继承的 free PLT，未新增 provider、导入绑定或原生快照驱动的 Python
语义模型；service/JNI/SVC、显式 syscall 172/173 与 late-JNI/Java-dispatch
账本不变。前缀合成 JNI acquisition、真实 JVM、后续 VM/suffix 返回、
完整 signer、普通 Cronet 六头、Android、physical PAC 与线上验收仍
未验证。见
[u32 查询后 query 析构证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_u32_query_destructor_return_dynamic_20261122.json)。

冻结 capture、12 项独立原版代码对照、56 项篡改拒绝、默认离线校验与
独立 fresh ELF/Bionic replay 通过，重放与冻结 JSON 逐字段一致。666 个
Python 文件编译、公共扫描、三种错误 CLI 参数、冻结覆盖拒绝（证据 hash
不变）、源码指纹匹配与空白检查通过。

2026-11-22：从 `+0x10a1e0` 继续进入 identifier 缓存 getter
`+0x2886b0 -> +0x25bd8c`，先重验冻结 query 析构的 734 点路径、
code/trace 摘要、free 调用与原版对象写入、descriptor 完整性及三个
默认字符串保护记录。wrapper 的 X0 保留 packed descriptor
`0x7004cbe8`，X8 接收输出引用 `0x7004d178`。

当前为冷缓存路径。原版匹配 Bionic 的两次分配分别为 48 和 16 字节，
得到普通互斥量 `0x136d4020` 与空 cache pair `0x136d73a0`；前者复用
刚释放的 query payload 地址。两个缓存初始化 guard 已发布，输出引用
由原版指令清零。新段共 1147 点，在 `+0x255d38` 调用 fopen 的 BL 前
停止，尚未执行 PLT `+0x348460` 或任何 fopen/fread/fclose 主体。解码
path/mode 的长度为 12/2，公开记录只保留含 NUL 摘要。

停止时 output 与 cache pair 均为空，当前 cache mutex 仍持有，seed
guard 仍 pending；未声称 identifier 已生成、发布、callback 已返回、
scope 已释放或寄存器已恢复。完整 48 字节 descriptor、cache globals
与原版写宽核对，前三个默认字符串各 24 字节对象与各八字节 payload
在本段持续写保护下保持完整。allocator 仅新增两次 malloc，计数变为
585，free/gc/flush 不变；继承 service/JNI/SVC、显式 syscall 172/173、
late-JNI/Java-dispatch 账本保持。未新增 provider 或导入绑定。停点选在
caller 的 BL，避免继承的 PLT 路由覆盖观察器设置的停止 PC。

既有 identifier owner 的 44 项 fresh 原版/Python 对照覆盖两基址的
32 项 cache 与 12 项 formatter 场景；固定显式 seed 文件服务只用于
这些独立组件对照。另有 19 项页回滚检查，范围不含外部 provider 效果。
比较声明的 image pages、guest payload 与明确的 outer-scope/formatter
scratch，不比较其他 physical spills 与 PAC；不向模型灌入 native
快照。serialized guard、继承 gettid/OS/JNI provider 仍为显式边界；
真实 JVM、本前缀完整 identifier 生成、后续 VM/suffix 返回、完整 signer、
Android、physical PAC 与线上接受仍未验证。见
[identifier seed-open 边界证据](../platforms/bytedance/tomato/evidence/vm9_native_171_identifier_seed_open_boundary_dynamic_20261122.json)。

冻结 capture、44 项 fresh 原版/Python 对照、19 项组件页回滚检查及
44 项篡改拒绝通过；默认离线校验与独立 fresh ELF/Bionic replay 通过，
重放与冻结 JSON 逐字段一致。667 个 Python 文件编译、公共扫描、三种
错误 CLI 参数、冻结覆盖拒绝（证据 hash 不变）、源码指纹匹配与空白
检查通过。当前 fopen 调用、identifier 生成及完整 signer 的边界保持。

2026-11-22：从 `+0x255d38` 原版 fopen BL 继续，先逐项重验冻结的
1147 点 seed-open 路径、code/trace 摘要、缓存对象、guard、descriptor
与三个默认字符串保护记录。继承的导入路由进入匹配 Bionic 原版
fopen `+0x57cd8`。`libc+0x6a6a0` 的 openat SVC 使用原 pathname、
AT_FDCWD、flags=0、mode=0；既有虚拟 OS 对非 `/proc/stat` 路径返回
-2。原版 errno 四字节写入变为 2，已选 static FILE 的 acquired flag
以四字节清零，观察点 303 返回 NULL；没有新增文件或熵 provider。

FILE 为 `0x510e5bb8`，extension 为 `0x510e54d0`，分别核对 0x98 与
0x68 字节。seed initializer 在观察点 308 返回 W0=`0xffffffff`
（signed32 -1），但 caller 随后仍以两次原版单字节 store 发布 seed
guard。16 字节 seed 保持全零并受持续写保护；完整 descriptor、此前
三个默认对象及 payload、空 output/cache pair 和持有中的 cache mutex
分别核对。当前主镜像 allocator ledger/counts 不变，服务计数只新增
一次 syscall-56，libc SVC ledger 只追加该原版 SVC；其余 JNI、main
SVC、syscall 172/173、late-JNI/Java-dispatch 账本保持。

新段共 381 点，停在 `+0x25bd1c` 调用 formatter `+0x255d84` 的 BL 前。
本路径没有执行 fread/fclose 或 formatter；已核对 fopen 与 seed
initializer 的栈返回，外层 identifier callback 仍在进行。

16 项 fresh 原版/Python readonly FILE 对照覆盖两基址的打开/重复打开、
失败、fd 零值/边界/溢出、binary 与非法 mode；另有 27 项组件拒绝检查，
仅回滚 guest pages、mapping records 与 cursor，不回滚外部 provider
效果。对照使用独立构造的输入与既有 FILE owner，比较声明的 stdio、
global/TLS/guest/mapping 字节及有序 OS 效果，不将原生快照送入 Python
语义模型。继承 virtual OS/TLS/JNI 与 serialized guard 的限制保留；
成功的熵访问、本次 identifier 生成、完整 VM 返回、独立 signer、
Android/PAC 与线上接受仍未验证。见
[seed-open 失败证据](../platforms/bytedance/tomato/evidence/vm9_native_171_identifier_seed_open_failure_dynamic_20261122.json)。

冻结 capture、16 项原版/Python FILE 对照、27 项组件回滚检查及 43 项
篡改拒绝通过；默认离线校验与独立 fresh ELF/Bionic replay 通过，重放
与冻结 JSON 逐字段一致。668 个 Python 文件编译、公共扫描、三种错误
CLI 参数、冻结覆盖拒绝（证据 hash 不变）、源码指纹匹配与空白检查
通过。当前 formatter 调用和完整 signer 的未验证边界保留。

2026-11-22：从 `+0x25bd1c` 的 formatter BL 继续，先重验冻结 seed-open
失败段的 381 点路径、code/trace、fopen/seed return、errno/FILE/guard
写入与保护记录。原版 `+0x255d84` 完成 template/alphabet lazy 解码，
两次进入 `+0x255ec0`。四次八字节 state store 后状态仍全零；两次
八字节 scratch store 也保留零。37 次原版单字节 store 生成 36 字符与
结尾 NUL，核对长度、含 NUL 的摘要及完整 64 字节窗口的剩余区域；
不公开 identifier 或 seed 原始字节，写事件只保留位置/宽度/观察点。

formatter 在观察点 1139 返回，SP 与 X19-X29 恢复。X0 只作为附带
寄存器值观察，不解释为成功码。新段共 1140 点，停在 `+0x25bd24`
调用 `+0x32a1f0` 的 BL 前，X0=24；该分配未执行。三个默认对象与
payload、完整 descriptor、cache 对象/guard、输出引用与 errno 持续
写保护，allocator ledger/counts、继承 service/JNI/SVC/late dispatch
账本保持；未新增 provider 或导入绑定。外层 identifier callback 与
cache 发布仍未完成。

14 项 fresh 原版/Python formatter 对照覆盖两基址上的六组既有
template/alphabet/seed/output 场景与显式全零 seed 场景；核对声明的
guest image/payload 与 scratch 内存。另有 19 项既有组件页回滚检查，
外部 provider 效果不在回滚范围。未把原生快照用作 Python 语义模型
输入。成功熵读取、当前 identifier 对象构造/发布、完整 VM 返回、
独立 signer、真实 JVM/Android/PAC 与线上接受仍未验证。见
[identifier formatter 返回证据](../platforms/bytedance/tomato/evidence/vm9_native_171_identifier_formatter_return_dynamic_20261122.json)。

冻结 capture、14 项原版/Python formatter 对照、19 项组件页回滚检查与
35 项篡改拒绝通过；默认离线校验和独立 fresh ELF/Bionic replay 通过，
重放与冻结 JSON 逐字段一致。669 个 Python 文件编译、公共工作树扫描、
三种错误 CLI 参数、冻结覆盖拒绝（证据 hash 不变）、源码指纹匹配与
空白检查通过；4 项 Rust 单元测试通过。扫描器回归测试因沙箱禁止创建
临时 `.git` fixture 未能完成，本轮该测试集保持未验证。当前下一次分配、
identifier 对象构造/发布和完整 signer 的未验证边界保留。

2026-11-23：从 `+0x25bd24` 的 operator new BL 继续，先重验冻结
formatter 段的 1140 点路径、code/trace、两次 state advance、输出摘要、
写入位置/宽度与保护记录。原版 operator new 经匹配 Bionic malloc 分配
24 字节字符串对象 `0x136d9640`；原版 `+0x248344` 构造函数再分配
37 字节 payload `0x136d4050`。四次原版对象写入的宽度依次为 8/4/4/8，
核对 vtable、capacity=37、length=36 和 payload 指针。继承的 host
strlen/memcpy provider 测量并复制含 NUL 的 formatter 输出，逐字节相等；
原版 Bionic strlen/memcpy 主体未执行。不公开 identifier/seed 原始字节
或写事件的字节值，公开证据只保留位置、长度与摘要。

构造函数在观察点 293 返回，SP 与 X19-X29 恢复。新段共 295 点，停在
`+0x25bd3c` 调用 `+0x1625a4` 的 BL 前，X0 指向 temporary reference
`0x7004b8c0`，X1 指向新字符串；该引用构造调用尚未执行。三个默认
对象及 payload、完整 descriptor、cache globals/mutex/pair、输出引用、
完整 64 字节 formatter 源窗口和 errno 持续写保护。allocator 只新增
24/37 字节两次 malloc，malloc 总计 587；free/gc/flush 与继承的
service/JNI/SVC、syscall 172/173、late-JNI/Java-dispatch 账本保持。
未新增 provider 或导入绑定，外层 identifier callback 与 cache 发布
仍未完成。

14 项 fresh 原版/Python 对照覆盖两基址的六组既有字符串构造场景与
operator new 成功场景，组件分配器明确为合成 provider；9 项既有
string-wrapper 拒绝检查核对 guest-page 回滚，外部 provider 效果不在
回滚范围。未将原生快照送入 Python 语义模型。引用构造、cache 发布、
成功熵访问、完整 VM 返回、独立 signer、真实 JVM/Android/PAC 与线上
接受仍未验证。见
[identifier 字符串构造返回证据](../platforms/bytedance/tomato/evidence/vm9_native_171_identifier_string_constructor_return_dynamic_20261123.json)。

冻结 capture、14 项原版/Python 对照、9 项组件页回滚检查及 42 项篡改
拒绝通过；默认离线校验与独立 fresh ELF/Bionic replay 通过，重放与
冻结 JSON 逐字段一致。670 个 Python 文件编译、公共扫描、三种错误
CLI 参数、冻结覆盖拒绝（证据 hash 不变）、源码指纹匹配与空白检查
通过。此前冻结证据和语义 owner 的基线 hash 保持不变。当前引用构造
调用、cache 发布和完整 signer 的未验证边界保留。

2026-11-23：从 `+0x25bd3c` 的引用构造 BL 继续，先逐项重验冻结
字符串构造段的 295 点路径、code/trace、两次分配、原版对象写入、
继承 memcpy 效果、栈返回与保护记录。原版 `+0x1625a4` 清空临时
pair，进入诊断 scope，写入字符串指针并创建四字节引用计数。诊断
table 的槽 100 起初为空，原版 48 字节分配创建递归互斥量
`0x136d4080`；scope 进入时 state=0x4001、owner=137，退出后恢复
state=0x4000、owner=0。既有 guard、global lock 与 table 保留，仅
该 table 槽被写入；global lock 前后摘要相同。

引用构造在观察点 1474 返回，identifier factory 在 1483 返回；前者
核对 SP 与 X19-X29，后者依据其真实保存帧及未改寄存器核对完整
恢复，SP 从 `0x7004b850` 恢复为 `0x7004b8b0`。临时引用
`0x7004b8c0` 指向字符串 `0x136d9640`，计数块 `0x136d82e0` 为 1。
新段共 1485 点，停在 `+0x25be18` 调用输出赋值 `+0x162620` 的 BL
前。该赋值、temporary release 和 cache 发布均未执行；output/cache
pair 仍为空，cache mutex 仍持有，外层 getter 尚未返回。X0 为附带
寄存器值，不解释为字符串或计数结果。

前三个默认对象及 payload、完整 descriptor、新字符串对象与含 NUL
payload、formatter 源窗口、cache 状态和 errno 持续写保护。仅新增
48/4 字节两次 malloc，总计 589；free/gc/flush 和继承 service/JNI/SVC、
syscall 172/173、late-JNI/Java-dispatch 账本不变。未新增 provider 或
导入绑定；不公开 identifier/seed 原始字节、初始化前的引用/计数值
或写事件值。

8 项 fresh 原版/Python 对照覆盖两基址、冷/热诊断锁与普通/NULL
字符串输入，比较声明的 image pages、guest payload、scope 字节及
有序分配/锁效果；分配器和线程 id 服务为显式组件 provider。4 项
既有引用构造拒绝检查核对 guest-page 回滚，外部 provider 效果不在
回滚范围。未将原生快照送入 Python 语义模型。输出赋值、临时引用
释放、cache 发布、完整 getter/VM 返回、独立 signer、真实 JVM/
Android/PAC 与线上接受仍未验证。见
[identifier 引用与工厂返回证据](../platforms/bytedance/tomato/evidence/vm9_native_171_identifier_reference_factory_return_dynamic_20261123.json)。

冻结 capture、8 项原版/Python 对照、4 项组件页回滚检查及 45 项篡改
拒绝通过；默认离线校验与独立 fresh ELF/Bionic replay 通过，重放与
冻结 JSON 逐字段一致。671 个 Python 文件编译、公共扫描、三种错误
CLI 参数、冻结覆盖拒绝（证据 hash 不变）、源码指纹匹配与空白检查
通过。此前冻结证据和语义 owner 的基线 hash 保持不变。当前外层输出
赋值、cache 发布和完整 signer 的未验证边界保留。

2026-11-23：从 `+0x25be18` 继续，先重验冻结 reference/factory 段的
1485 点路径、code/trace、引用与计数写入、诊断锁、工厂返回及保护记录。
原版 `+0x162620` 将临时引用赋给输出，计数由 1 增至 2；`+0x15e1a8`
释放临时拥有权，计数降回 1，但 temporary pair 的字节不清零。原版
`+0x1633b0` 将输出 pair 发布到 cache，计数再增至 2。输出与 cache
同指字符串 `0x136d9640` 和 counter `0x136d82e0`；临时引用生命周期
已经结束，不能因其残留 pair 字节而继续算作一个拥有者。

cache mutex 在观察点 622 解锁，getter `+0x25bd8c` 在 631 返回，
wrapper `+0x2886b0` 在 633 返回。对照原版保存的 caller frame 与未变
寄存器，SP、X19-X29 均恢复。新段共 633 点，停在 VM continuation
`+0x16aa4c` 指令之前，尚未恢复执行 VM。X0 是附带寄存器值，实际
对象结果通过输出引用核对。三个诊断锁进出循环复用既有 entry；未新增
分配或释放，allocator、service/JNI/SVC、syscall 172/173、late-JNI/
Java-dispatch 账本保持，未新增 provider 或导入绑定。

前三个默认对象与 payload、完整 descriptor、新字符串对象及含 NUL
payload、identifier globals 和 errno 持续写保护。后续函数合法复用
formatter 旧栈窗口，因此该窗口仅记录摘要，不再作为存活 payload
写保护；不公开 identifier/seed 原始字节或写事件值。

16 项 fresh 原版/Python cache 对照覆盖两基址上的八组既有场景，包括
冷/热缓存、seed-open 失败、零 seed、输出别名和跨页输出；19 项既有
拒绝检查核对 guest-page 回滚，外部 provider 效果不在回滚范围。文件、
分配及线程服务为显式组件 provider，未将原生快照送入 Python 语义
模型。后续 VM 执行、成功熵访问、完整独立 signer、真实 JVM/Android/
PAC 与线上接受仍未验证。见
[identifier 缓存发布证据](../platforms/bytedance/tomato/evidence/vm9_native_171_identifier_cache_publication_dynamic_20261123.json)。

冻结 capture、16 项原版/Python 对照、19 项组件页回滚检查及 43 项篡改
拒绝通过；默认离线校验与独立 fresh ELF/Bionic replay 通过，重放与
冻结 JSON 逐字段一致。672 个 Python 文件编译、公共扫描、三种错误
CLI 参数、冻结覆盖拒绝（证据 hash 不变）、源码指纹匹配与空白检查
通过。此前冻结证据和语义 owner 的基线 hash 保持不变。本次 identifier
缓存发布与 callback 返回已闭合；后续 VM 指令、完整独立 signer 与
线上验收仍未验证。

2026-11-23：从 `+0x16aa4c` 恢复原版 VM，先重验冻结 identifier
publication 段的 633 点路径、code/trace、三次计数变更、输出/cache pair、
锁释放、callback 返回与保护记录。新段共 686 点，VM cursor 从
`+0x10a1e0` 前进至 `+0x10a208`，停在下一次 `+0x16aa48` 调用前。
两个边界的 SP 与 X19-X29 摘要相同。三个默认字符串及 payload、新
identifier 对象及 payload、输出/cache pair、counter、cache mutex、
相关 globals 与 errno 持续写保护；输出与 cache 仍共享同一 pair，
计数为 2，cache mutex 保持未持有，errno 为 2。allocator、继承的
service/JNI/SVC、syscall 172/173 与 late-JNI/Java-dispatch 账本不变。
未新增 provider 或导入绑定。

下一份 48 字节 packed descriptor 位于 `0x7004cda8`，与旧调用区不同。
原版 wrapper `+0x288508` 的完整 28 字节表明：从 descriptor 读取
target `+0x32a1f0` 和 X64 size=24，再把返回指针写入 descriptor+16
（`0x7004cdb8`）。wrapper 与 target 入口代码均已固定；该 VM 调用、
wrapper、分配和结果写回尚未执行。公开记录只保留 descriptor 摘要与
已定义的参数/地址，不公开原始 descriptor、identifier/seed 或写事件值。
VM 的参数区写入按位置和宽度记录，仍存活的字符串与缓存持续受保护。

复用现有分配 wrapper owner，20 项 fresh 原版/Python 组件对照覆盖
两基址上的十组场景：零/一/24/4097/uint64 最大 size、高指针、跨页
输入/结果、provider 改写和 packed alias。组件 malloc 为显式合成
provider；9 项既有拒绝检查核对 guest-page 回滚，外部 provider 效果
不在回滚范围。组件独立执行不代表本次主路径分配已经执行；未将原生
快照送入 Python 语义模型。独立 Python VM continuation、成功熵读取、
后续 VM 返回、完整独立 signer、原生 NULL/new-handler/throw、真实
JVM/Android/PAC 与线上接受仍未验证。见
[identifier 后 VM 边界证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_identifier_vm_boundary_dynamic_20261123.json)。

冻结 capture、20 项原版/Python 分配对照、9 项组件页回滚检查及 42 项
篡改拒绝通过；默认离线校验与独立 fresh ELF/Bionic replay 通过，重放
与冻结 JSON 逐字段一致。673 个 Python 文件编译、公共扫描、三种错误
CLI 参数、冻结覆盖拒绝（证据 hash 不变）、源码指纹匹配与空白检查
通过。此前冻结证据和语义 owner 的基线 hash 保持不变。当前下一次
分配、后续 VM 返回、完整独立 signer 和线上验收的未验证边界保留。

2026-11-23：重验 identifier 后冻结的 686 点 VM 路径，在现有仿真输入下
继续执行 `+0x16aa48` 分配调用。原版 wrapper `+0x288508` 从 packed
descriptor 读取 operator new `+0x32a1f0` 与 size=24；观察点 14 经
PLT `+0x347fd0`，15 进入匹配 Bionic 的原始 malloc `libc+0x1bb08`。
138 返回指针 `0x136d9660`，143 在 `+0x288518` 写入 descriptor+16
（`0x7004cdb8`），144 核对写回完成。146 返回 VM continuation
`+0x16aa4c`，对照调用前 SP 与 X19-X29 摘要均恢复，输入与 descriptor
尾部摘要保持。本次主路径使用继承的真实 Bionic 分配器，没有新增
malloc provider 或导入绑定。

新段共 681 点，VM cursor 从 `+0x10a208` 前进到 `+0x10a228`，停在
下一次 `+0x16aa48` 调用前。新的 48 字节 descriptor 在 `0x7004cdf8`；
完整 12 字节 wrapper `+0x2884cc` 将 target `+0x2481ac` 与对象地址
`0x136d9660` 取出，然后尾调用。该次 VM 调用、wrapper 与 target
均未执行。新分配内容仅保留摘要，未将未初始化内存解释成有效字段。

三个默认字符串及 payload、identifier 对象及含 NUL payload、输出/
cache pair、counter、cache mutex、相关 globals 与 errno 持续写保护，
没有重叠写入；引用计数保持 2，cache mutex 未持有，errno 保持 2。
只新增一次 24 字节 alloc 事件，malloc 589→590，free/gc/flush 不变；
service/JNI/SVC、syscall 172/173 与 late-JNI/Java-dispatch 账本不变。
公开记录只包含摘要、长度、已定义指针/标量及写入位置/宽度，不公开
identifier/seed、descriptor 或分配原始字节，不将原生快照送入 Python
语义模型。

复用现有 allocation callback owner，20 项两基址 fresh 原版/Python
组件对照使用显式合成 malloc；9 项拒绝检查核对 guest-page 回滚，外部
provider 效果仍不在回滚范围。这些组件对照未建立独立 owning allocator
一致性。原生 NULL/new-handler/throw、独立 Python VM continuation、
成功熵读取、剩余 VM 返回、完整 signer、真实 JVM/Android/PAC 与线上
接受仍未验证。见
[identifier 后分配返回证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_identifier_allocation_return_dynamic_20261123.json)。

冻结 capture、20 项原版/Python 分配对照、9 项组件页回滚检查及 50 项
篡改拒绝通过；默认离线校验与独立 fresh ELF/Bionic replay 通过，重放
与冻结 JSON 逐字段一致。674 个 Python 文件编译、公共扫描、三种错误
CLI 参数、冻结覆盖拒绝（证据 hash 不变）、源码指纹、LF/属性规则与
空白检查通过。11 个前序冻结证据和语义 owner 的基线 hash 保持不变。
当前闭合到 24 字节分配结果写回、callback 返回及下一次 VM 调用前；
下一 target `+0x2481ac`、剩余 VM、完整独立 signer 与线上接受仍未验证。

2026-11-23：先重验冻结的 681 点 identifier 后分配段，再执行
`+0x2884cc -> +0x2481ac` 默认 StringObject 构造，目标是刚分配的
24 字节堆对象 `0x136d9660`。原版构造器读取 ELF `+0x6e168` 的
初始 descriptor，写入 vtable `+0x34f5f8`、capacity=8、length=0，
经继承的真实匹配 Bionic malloc 申请 8 字节 payload。观察点 141
返回地址 `0x136d82e8`，随后写入对象的 payload 指针，并只写一字节
NUL；其余七字节保持写入前摘要。147 在 `+0x2481f8` 返回，148 到达
VM `+0x16aa4c`，SP 与 X19-X29 摘要均恢复，packed descriptor 保持。
X0 只作为观察到的 payload 指针记录，不解释为独立构造成功状态。

新段共 858 点，VM cursor 从 `+0x10a228` 前进至 `+0x10a250`，停在
下一次 `+0x16aa48` 调用前。48 字节 descriptor 在 `0x7004cd80`；
完整 16 字节 wrapper `+0x288530` 将 scope 地址 `0x7004d1d8` 放入
X0，新 StringObject 地址 `0x136d9660` 放入 X1，再尾调用诊断入口
`+0x26c858`。此调用、wrapper 与 target 均未执行，参数只作静态投影。

此前三个默认字符串及 payload、identifier 对象及含 NUL payload、
输出/cache pair、counter、cache mutex、相关 globals 与 errno 持续
写保护，没有重叠写入；callback 返回后将新堆对象及完整八字节 payload
加入保护范围。计数仍为 2、cache mutex 未持有、errno 为 2。只新增
一次八字节 alloc 事件，malloc 590→591，free/gc/flush 与继承的
service/JNI/SVC、syscall 172/173、late-JNI/Java-dispatch 账本不变。
未新增 provider 或导入绑定。公开记录只包含摘要、长度、已定义字段
和写入位置/宽度，不公开 identifier/seed、packed descriptor 或分配
原始内容，不把未初始化内存解释成有效字段。

复用既有默认构造观察 owner 的 18 项原版布局/写宽/SP 检查，以及
consumer 语义 owner 的 8 项两基址 fresh 原版/Python 对照，覆盖正常、
NULL 分配、跨页对象及 packed alias；这些组件使用显式合成 malloc。
12 项既有 consumer-family 拒绝检查核对 guest-page 回滚，外部 provider
效果不在回滚范围。原生快照未作为 Python 语义模型输入。独立 owning
allocator 一致性、真实 Bionic NULL 分支、独立 Python VM、成功熵读取、
剩余 VM 返回、完整 signer、真实 JVM/Android/PAC 与线上接受仍未验证。
见 [identifier 后堆字符串构造证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_identifier_heap_string_constructor_return_dynamic_20261123.json)。

冻结 capture、18 项原版布局检查、8 项原版/Python 对照、12 项组件页
回滚检查与 54 项篡改拒绝通过；默认离线校验与独立 fresh ELF/Bionic
replay 通过，重放与冻结 JSON 逐字段一致。675 个 Python 文件编译、
公共扫描、三种错误 CLI 参数、冻结覆盖拒绝（证据 hash 不变）、源码
指纹、LF/属性规则与空白检查通过。15 个前序证据和 owner 的基线 hash
保持不变。本次闭合到堆字符串默认构造返回及下一 VM 调用前；诊断
scope `+0x26c858`、剩余 VM、完整独立 signer 与线上接受仍未验证。

2026-11-23：重验冻结的 858 点堆字符串构造段，继续执行
`+0x288530 -> +0x26c858` 诊断入口，输入为新 StringObject 地址
`0x136d9660`，scope 在 `0x7004d1d8`。地址选出 bucket 102，table slot
`0x136f8330` 原为空。原版全局 mutex 加锁后，经匹配 Bionic malloc
分配 48 字节 entry `0x136d40b0`，构造递归 mutex 并发布到该槽。
global mutex 随后恢复未持有状态，再经原版 Bionic pthread_mutex_lock
持有新 entry；状态为 `0x4001`、owner=137，scope 的 W32 lock result
从初始化值 -233 更新为 0。scope+12 的四字节 padding 摘要保持。

390 在 `+0x26c98c` 返回，391 到达 VM continuation `+0x16aa4c`，
SP 与 X19-X29 恢复，packed descriptor 保持。新段共 947 点，VM cursor
从 `+0x10a250` 前进到 `+0x10a270`，停在下一次 `+0x16aa48` 调用前。
下一 descriptor 位于 `0x7004cda8`，完整 28 字节 wrapper `+0x288508`
选择 operator new `+0x32a1f0`、size=4，预期结果槽为 `0x7004cdb8`。
该次调用、wrapper、分配与结果写回均未执行。新诊断 mutex 在停止点
仍持有，尚未执行该 entry 的解锁，scope 的完整生命周期仍未闭合。

既有三个默认字符串、identifier 字符串、新堆字符串及各 payload、
输出/cache pair、counter、cache mutex、相关 globals 和 errno 持续
写保护；另外保护 identifier 的旧 100 号 entry 及已初始化 guard。
table 除 102 号槽外摘要保持，只记录该槽的一次八字节发布。callback
返回后将 active scope 和 held entry 加入保护范围。引用计数仍为 2，
cache mutex 未持有，errno 为 2。只增加一次 48 字节 alloc 事件，malloc
591→592，其他 allocator、service/JNI/SVC、syscall 172/173 及 late-JNI/
Java-dispatch 账本不变，未新增 provider 或导入绑定。公开记录只保留
摘要、长度、已定义字段及写位置/宽度，不公开原始 identifier/seed、
packed descriptor、padding 或分配内容。

14 项两基址 fresh 原版/Python 对照覆盖七组场景，在既有六组之外补入
全局表已初始化而目标槽为空的路径；组件 allocation 为显式合成 provider，
原版匹配 Bionic mutex body 执行。7 项既有拒绝检查核对 guest-page 回滚，
外部 allocator 效果不在回滚范围；原生快照不作为 Python 语义模型输入。
完整 scope 生命周期、竞争/宿主并发、独立 owning allocator 一致性、
独立 Python VM、剩余 VM 返回、完整 signer、真实 JVM/Android/PAC 与
线上接受仍未验证。见
[identifier 后诊断入口证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_identifier_diagnostic_scope_entry_dynamic_20261123.json)。

冻结 capture、14 项原版/Python 对照、7 项组件页回滚检查及 62 项篡改
拒绝通过；默认离线校验与独立 fresh ELF/Bionic replay 通过，重放与
冻结 JSON 逐字段一致。676 个 Python 文件编译、公共扫描、三种错误
CLI 参数、冻结覆盖拒绝（证据 hash 不变）、源码指纹、静态范围唯一性、
LF/属性规则与空白检查通过。23 个前序证据和 owner 的基线 hash 保持。
本次闭合诊断入口返回及下一次 VM 调用前；停止点仍持有 102 号递归锁，
下一次四字节分配、该 scope 的完整生命周期、剩余 VM、完整独立 signer
与线上接受仍未验证。

2026-11-23：重验冻结的 947 点诊断入口段，在持有 102 号递归 mutex
的状态下执行下一次 `+0x288508 -> +0x32a1f0`，size=4。继承的原版
匹配 Bionic malloc 返回 `0x136d82f0`；观察点 143 在 `+0x288518`
写入 packed descriptor+16（`0x7004cdb8`），144 核对写回完成。146
返回 VM continuation `+0x16aa4c`，SP 与 X19-X29 恢复，输入 16 字节
与 descriptor 尾部摘要保持。

观察点 584 的 `+0x17208c: str w11, [x12, x10]` 对新分配执行一次
四字节写入。585 在 `+0x172090` 核对写入完成，初始化值为 1，随后
把该四字节区域加入写保护。该 VM 内部观察点不导出 GP 寄存器，只保留
已验证的初始化谓词、位置/宽度和摘要；未初始化的分配内容仅记录摘要。
新段共 1009 点，VM cursor 从 `+0x10a270` 经 `+0x10a284` 前进至
`+0x10a29c`，停在下一次 VM 调用前。新的 48 字节 descriptor 位于
`0x7004cd70`，完整 12 字节 wrapper `+0x288540` 将 scope 地址
`0x7004d1d8` 作为 X0 传给 `+0x26c9d0`。该解锁调用、wrapper 与
target 尚未执行，诊断 scope 的完整生命周期仍未闭合。

既有字符串及 payload、输出/cache pair、identifier counter、cache
mutex、相关 globals 与 errno 持续保护；另外保护 active scope、held
entry、完整诊断表、global lock 及两个全局指针字段。102 号 entry 保持
`0x4001`、owner=137，scope result=0，100 号 identifier entry 保持。
旧 packed 调用区为可复用参数存储，不作为存活对象保护。只增加一次
四字节 alloc 事件，malloc 592→593，其他 allocator 与继承的
service/JNI/SVC、syscall 172/173、late-JNI/Java-dispatch 账本不变。
没有新增 provider 或导入绑定，不公开原始 identifier/seed、packed
descriptor、未初始化内容或每次写入的寄存器值。

复用既有 20 项分配 wrapper 原版/Python 对照，新增两基址明确 size=4
的对照，共 22 项；组件 malloc 为显式合成 provider。9 项既有拒绝检查
核对 guest-page 回滚，外部 provider 效果不在回滚范围；不将原生快照
作为 Python 语义模型输入。后续解锁、完整 scope 生命周期、独立 owning
allocator 一致性、原生 NULL/new-handler/throw、独立 Python VM、剩余
VM 返回、完整 signer、真实 JVM/Android/PAC 与线上接受仍未验证。见
[诊断后四字节分配证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_diagnostic_small_allocation_return_dynamic_20261123.json)。

冻结 capture、22 项原版/Python 分配对照、9 项组件页回滚检查及 62 项
篡改拒绝通过；默认离线校验与独立 fresh ELF/Bionic replay 通过，重放
与冻结 JSON 逐字段一致。677 个 Python 文件编译、公共扫描、三种错误
CLI 参数、冻结覆盖拒绝（证据 hash 不变）、源码指纹、内部寄存器过滤、
静态范围唯一性、LF/属性规则和空白检查通过。25 个前序证据和 owner
的基线 hash 保持。本次闭合四字节分配、结果写回和 VM W32 初始化；
停止点仍持有诊断锁，下一 scope 解锁、完整生命周期、剩余 VM、完整
独立 signer 与线上接受仍未验证。

2026-11-23：重验冻结的 1009 点四字节分配/初始化段，执行
`+0x288540 -> +0x26c9d0` 清理当前诊断 scope。scope result=0，原版
tail branch 进入匹配 Bionic `pthread_mutex_unlock`。观察点 41 在
`libc+0x68e48` 通过四字节 store 清除 owner，44 在 `libc+0x68e54`
通过半字 release store 将状态从 `0x4001` 改为 `0x4000`。42 和 45
分别核对两个步骤，内部 GP 寄存器不导出。55 返回 VM continuation
`+0x16aa4c`，SP 与 X19-X29 恢复，packed descriptor 保持。

scope storage 与四字节 padding 摘要在返回前保持；返回时结束该 scope
生命周期，后续不再解码其对象字段，只保留栈存储的地址和摘要，允许
VM 合法复用。bucket 102 的 entry `0x136d40b0` 仍保留在进程表中，
mutex owner=0、state=`0x4000`。entry 的 vtable/tail 在解锁过程中保护，
返回后将已释放的 header 也加入保护。这闭合当前样本的诊断进入/离开
配对，不表示进程拥有的诊断 entry 被析构或释放。

既有字符串及 payload、输出/cache pair、identifier counter、cache
mutex、globals、errno、完整诊断表、global lock、其他 entry 和新四字节
word 持续保护。word 保持为 1。没有新增分配或释放，allocator 与继承的
service/JNI/SVC、syscall 172/173、late-JNI/Java-dispatch 账本不变，未
增加 provider 或导入绑定。新段共 921 点，VM cursor 从 `+0x10a29c`
前进至 `+0x10a2c8`，停在下一次调用前。

下一 descriptor 位于 `0x7004ca78`，完整 20 字节 wrapper `+0x28880c`
选择 formatter `+0x248908`，目标为新堆 StringObject；记录 format 指针，
packed W2 只保留宽度和摘要，标注其向 X2 零扩展，不公开实际格式串、
变参值、identifier/seed、packed descriptor 或写入值。该调用、wrapper
与 formatter 均未执行，静态参数投影不代表格式化行为已验证。

16 项两基址 fresh 原版/Python leave 对照覆盖零/高位 input、跨页 scope、
正常释放、递归计数、非零 saved result、空 entry 和 owner 不匹配。使用
独立 Python 构造的组件状态，实际 leave wrapper 执行；leave 不分配或
释放。6 项拒绝检查核对 guest-page 回滚，外部 observer 效果不在回滚
范围，原生快照不作为 Python 语义输入。竞争/宿主并发、完整物理 stack/
返回 ABI、独立 Python VM、剩余 VM 返回、完整 signer、真实 JVM/Android/
PAC 与线上接受仍未验证。见
[诊断 scope 离开返回证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_diagnostic_scope_leave_return_dynamic_20261123.json)。

冻结 capture、16 项原版/Python leave 对照、6 项组件页回滚检查及 60 项
篡改拒绝通过；默认离线校验与独立 fresh ELF/Bionic replay 通过，重放
与冻结 JSON 逐字段一致。678 个 Python 文件编译、公共扫描、三种错误
CLI 参数、冻结覆盖拒绝（证据 hash 不变）、源码指纹、scope 生命周期
字段与内部解锁寄存器过滤、静态范围唯一性、LF/属性规则和空白检查通过。
27 个前序证据和 owner 的基线 hash 保持。本次闭合诊断 scope 解锁及
返回 VM；停止点位于 formatter `+0x248908` 调用前，后续格式化、剩余
VM 返回、完整独立 signer、真实 JVM/Android/PAC 与线上接受仍未验证。

2026-11-23：重验冻结的 921 点诊断 scope 离开段，执行完整 20 字节
wrapper `+0x28880c -> +0x248908`。实际 W2 在 formatter 入口保持四字节
操作数并零扩展；原版匹配 Bionic `vsnprintf` 经 `+0x347f70` 执行一次。
观察点 2276 返回 VM continuation `+0x16aa4c`，SP 与 X19-X29 恢复，
48 字节 packed descriptor 在返回前保持。新堆 StringObject `0x136d9660`
的长度从 0 变为 6，容量保持 8，payload 仍为 `0x136d82e8`，包含终止
NUL。校验器要求同次运行的 W2 十进制转换与目标长度和 payload 摘要一致，
不导出实际 W2、格式串或明文。该关系检查不表示完整 GP/FP 变参帧或
清理后的物理 X0 返回 ABI 已有原版/Python 等价证明。

新增 16、8、32 字节三次分配，随后释放这三个临时块；主路径仍走继承的
原版匹配 Bionic allocator。malloc 593→596、free 268→271，gc/flush
保持。继承的 service/JNI/SVC、syscall 172/173、late-JNI/Java-dispatch
账本均不变，没有增加 provider 或导入绑定。既有字符串、payload、输出/
cache pair、counter、已初始化 word、诊断表和 locks/entries 持续保护，
target vtable 没有写入。callback 返回后把已格式化对象及完整 payload
capacity 加入保护。已结束生命周期的诊断 scope 不再解码，packed 参数
存储在返回后允许合法复用。

新段共 3156 点，VM cursor 从 `+0x10a2c8` 前进到 `+0x10a2f4`，停在
下一次调用前。下一 descriptor 位于 `0x7004ca98`；完整 28 字节 wrapper
`+0x2887f0` 选择 `+0x248780`，该 VM call、wrapper 与 target 均未执行。
只保留 descriptor 摘要和静态路由，不推断下一次 clone/append 已完成。
不公开原始 identifier/seed、packed descriptor、分配内容、padding、
每次写入值或寄存器转储。

20 项两基址 fresh 原版/Python 对照覆盖 signed/unsigned、W2 截断、
percent/literal/empty 格式、长字符串、跨页 packed 输入和 format/output
alias。组件采用显式合成 allocator 效果，匹配 Bionic printf 实际执行；
12 项拒绝检查核对 guest-page 回滚，外部 provider 效果不在回滚范围。
原生快照不作为语义模型输入。独立 owning allocator 一致性、原生失败/
throw 路径、完整物理 stack/GP/FP/PAC ABI、竞争/宿主并发、独立 Python VM、
剩余 VM 返回、完整 signer、真实 JVM/Android 与线上接受仍未验证。见
[诊断后 formatter 返回证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_diagnostic_formatter_return_dynamic_20261123.json)。

冻结 capture、20 项原版/Python formatter 对照、12 项组件页回滚检查及
62 项篡改拒绝通过；默认离线校验与独立 fresh ELF/Bionic replay 通过，
重放与冻结 JSON 逐字段一致，同次运行的 W2 转换与目标 payload 关系
断言通过。679 个 Python 文件编译、公共扫描、三种错误 CLI 参数、冻结
覆盖拒绝（证据 hash 不变）、源码指纹、退休 scope 与原始格式/变参/
寄存器过滤、静态范围唯一性、LF/属性规则和空白检查通过。34 个前序
证据和 owner 的基线 hash 保持。本次闭合 formatter 调用、Bionic printf、
临时块清理和返回 VM；下一次 `+0x2887f0 -> +0x248780` clone/append
尚未执行，剩余 VM 返回、完整独立 signer 与线上接受仍未验证。

2026-11-23：重验冻结的 3156 点 formatter 段，执行完整 28 字节
hidden-X8 wrapper `+0x2887f0 -> +0x248780`。X0 选择 36 字节 identifier，
X1 选择六字节格式化 StringObject，X8 指定目标 `0x7004d1d8`。这正是已
结束生命周期的诊断 scope 栈存储；新对象构造前只记录其地址、宽度和
存储摘要，不再解释旧 scope 字段，也不解码尚未构造的目标字段。

原版 `+0x2483e0` 在观察点 166 返回后，新 StringObject 的 length=36、
capacity=37、payload=`0x136d40e0`，payload 含 NUL 的摘要与第一个输入
一致。随后 tail branch 进入 `+0x246ba0` 追加第二个输入。629 返回
wrapper `+0x288804`，status W0=0，目标 length=42、capacity=64，
payload=`0x136df280`，包含终止 NUL；同次运行的关系断言要求其内容严格
等于第一个输入后接第二个输入。631 返回 VM continuation `+0x16aa4c`，
SP 与 X19-X29 恢复，packed descriptor 在 callback 返回前保持。

clone 增加一次显式 37 字节 malloc。追加时观察到 `+0x348320` 请求将
该 payload realloc 为 64 字节，实际进入匹配 Bionic `libc+0x1bb88`。
校验器分别核对 `+0x2469c4` 的返回指针、`+0x2469ec` 的八字节 pointer
写回和 `+0x2469f0` 的四字节 capacity 写回；这些过渡点不解码已退休的
旧 payload。继承的事件账本只增加那一次显式 malloc，malloc 596→597、
free 仍为 271，gc/flush 保持；该账本不枚举 realloc 内部分配/释放，
不能据此声称独立 owning allocator 等价。realloc 的移动与字段写回另行
记录。service/JNI/SVC、syscall 172/173、late-JNI/Java-dispatch 账本
不变，没有新增 provider 或导入绑定。

两个源对象及其 payload、其余既有字符串、输出/cache pair、counter、
已初始化 word、诊断表和 locks/entries 持续保护；callback 返回后把新
目标及当前完整 payload capacity 加入保护。新段共 1624 点，VM cursor
从 `+0x10a2f4` 前进到 `+0x10a324`，停在下一次 VM 调用前。下一 descriptor
为 `0x7004cab8`，完整 32 字节 wrapper `+0x2887d0` 选择 MD5 reference
helper `+0x25874c`；该 VM call、wrapper 与 target 尚未执行，不推断其
输入消费或摘要结果。原始字符串、identifier/seed、packed descriptor、
分配内容、padding、逐次写值和寄存器转储均不公开。

复用 16 项原版/Python 两基址对照，增加两个独立构造的 36＋6 字节
场景，共 18 项，覆盖 binary/empty、输入输出 alias、合成分配/增长失败
和跨页输出。8 项拒绝检查核对 guest-page 回滚，外部 provider 效果不在
回滚范围；组件 allocator 为显式合成服务，原生快照不进入语义模型。
完整物理 stack/GP/FP/PAC ABI、独立 owning allocator、原生失败/throw、
竞争/宿主并发、独立 Python VM、剩余 VM 返回、完整 signer、真实
JVM/Android 与线上接受仍未验证。见
[formatter 后 clone/append 返回证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_formatter_pair_return_dynamic_20261123.json)。

冻结 capture、18 项原版/Python clone/append 对照、8 项组件页回滚检查及
81 项篡改拒绝通过；默认离线校验与独立 fresh ELF/Bionic replay 通过，
重放与冻结 JSON 逐字段一致，包含第 594 点的 realloc 返回指针，以及
第 599、600 点的 pointer/capacity 写回核对。680 个 Python 文件编译、
公共扫描、三种错误 CLI 参数、冻结覆盖拒绝（证据 hash 不变）、源码
指纹、目标构造生命周期与退休 scope 检查、原始字符串/寄存器过滤、
静态范围唯一性、LF/属性规则和空白检查通过。37 个前序证据和 owner
的基线 hash 保持。本次闭合 36＋6 字节的顺序拼接、realloc 移动及
返回 VM；下一次 MD5 reference helper `+0x25874c` 尚未执行，剩余 VM
返回、完整独立 signer 与线上接受仍未验证。

2026-11-23：重验冻结的 1624 点 clone/append 段，执行完整 32 字节
hidden-X8 wrapper `+0x2887d0 -> +0x25874c`。实际来源仍为前一步的
42 字节 StringObject `0x7004d1d8`；wrapper 读取一个字节 flag 并零扩展，
本样本选择十六进制分支。观察点 74 进入真正的 MD5 计算入口 `+0x243c34`，
871 在 `+0x258608` 返回，16 字节结果与同次运行输入的独立 MD5 计算一致。
`+0x243bdc` 是计算内部的结果字节写入点，不是函数入口。原始输入、
raw digest 和最终摘要文本不导出，只记录长度、摘要及关系谓词。

临时引用位于 `0x7004b8c8`，construct 返回时 count=1；输出 pair
`0x7004c560` 在观察点 5175 赋值返回时 count=2，5369 临时引用释放
返回后输出 count=1。临时引用生命周期结束后只保留其存储地址和摘要，
不再解码其字段。输出在实际发布前不作为有效引用解码。结果 StringObject
为 `0x136d9680`，counter 为 `0x136d8300`，payload 为 `0x136df180`，
length=32、capacity=64，含终止 NUL。5392 返回 VM continuation
`+0x16aa4c`，SP 与 X19-X29 恢复，不把物理 X0 偶然值当作模型返回 ABI。

构造、赋值和释放均通过实际 scope 入口 `+0x26c858` 及离开
`+0x26c9d0`。正式校验器分别读取入口返回、活跃 leave 入口及已退休
leave 返回的状态，后者不再解码 scope 字段。诊断表只发布 bucket 104
的一次八字节槽写入，新 entry `0x136d40e0` 在三组 scope 配对之后仍保留，
状态为 `0x4000`、owner=0。该地址是先前 realloc 后已退休的旧 clone
payload 存储，不能继续按旧 payload 解释。global lock header 的合法
瞬态写入被允许，其 vtable/tail、已发布 entry 的 vtable/tail 及其他
存活区域持续保护；callback 返回后进一步保护输出 pair、结果对象、
counter/payload、完整表和完成后的诊断状态。

新增 24、8、48、4、64 字节五次 malloc 请求，只释放结果对象最初的
八字节 payload；继承计数 malloc 597→602、free 271→272，gc/flush
保持。service/JNI/SVC、syscall 172/173、late-JNI/Java-dispatch 账本
不变，没有新增 provider 或导入绑定。原有字符串、42 字节来源、输出/
cache pair、counter 和初始化 word 保持保护。新段共 6014 点，VM cursor
从 `+0x10a324` 前进到 `+0x10a348`，停在下一次调用前。下一 descriptor
为 `0x7004ca60`，完整 28 字节 wrapper `+0x288820` 选择 CRC helper
`+0x258bac`，该 VM call、wrapper 与 target 均未执行，不推断 CRC 结果。

复用 32 项两基址原版/Python 对照，新增四项独立 42 字节 raw/hex 场景，
覆盖全局表已初始化但目标槽为空的路径，共 36 项；匹配 Bionic 递归锁
实际执行，组件 allocator 效果为显式合成服务。8 项拒绝检查核对
guest-page 回滚，外部 provider 效果不在回滚范围。原生快照不进入语义
模型，同次运行来源字节仅用于关系断言。完整物理 stack/GP/FP/PAC ABI、
独立 owning allocator、原生失败/throw、竞争/宿主并发、独立 Python VM、
剩余 VM 返回、完整 signer、真实 JVM/Android 与线上接受仍未验证。见
[拼接后 MD5 reference 返回证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_pair_md5_return_dynamic_20261123.json)。

正式 capture 与默认离线校验均通过：6014 个观察点、36 项原版/Python
对照、8 项组件回滚检查及 90 项损坏证据拒绝检查。独立进程通过公开
`run()` 与 `validate()` 重新执行完整 ELF/Bionic 路径，所得 JSON 与冻结
证据逐字段一致。全部 681 个 Python 文件编译通过；公共扫描、三种错误
CLI 参数组合、冻结证据覆盖拒绝及拒绝前后 hash 不变、源码指纹、未发布
输出与已退休 scope/reference 的生命周期过滤、原始输入/digest/寄存器
省略、静态范围唯一性、LF/属性规则与空白检查均通过。44 个前序证据和
owner 文件保持基线 hash；下一 CRC 调用和完整独立 signer 仍未验证。

2026-11-23：完整重验冻结的 6014 点 MD5 reference 返回结果，并执行
28 字节 wrapper `+0x288820 -> +0x258bac`。CRC 的实际来源是上一检查点
保留的 32 字节十六进制 MD5 StringObject `0x136d9680`，payload 为
`0x136df180`。观察点 12 进入 buffer CRC `+0x24b298`，244 返回
`+0x258bc4`。guest ELF 的 `+0x96144` 表共 256 项、1024 字节，与独立
生成的 reflected CRC32 表一致；原版返回 W0 同时满足 guest 表计算和
同次运行输入的 `binascii.crc32` 关系。实际输入及 CRC 值不公开。

wrapper 在观察点 246 的 `+0x288830` 仅写四字节到 `0x7004ca70`，
247 在下一条指令检查写回结果。packed descriptor 的前 16 与后 28 字节
保持，249 返回 VM continuation `+0x16aa4c`，SP 和 X19-X29 恢复。
写回前只记录输出存储摘要，实际 store 后才检查其值。原来源、所有保留
的 MD5/reference/诊断区域及 CRC 表持续写保护。没有新增分配、释放、JNI
或服务效果，malloc/free/gc/flush 仍为 602/272/3/4；全部继承账本与前序
case result 逐字段相等，没有新增 provider 或导入绑定。

新段共 1206 点，VM cursor 从 `+0x10a348` 前进到 `+0x10a37c`。
下一 descriptor `0x7004cd80` 通过完整 16 字节 tail wrapper `+0x288530`
选择诊断 scope 入口 `+0x26c858`；该 VM call、wrapper 和 target 均未执行，
不推断下一 scope 的结果。原始输入、identifier/seed、CRC 数值、packed
descriptor、分配内容、padding、逐次写值和寄存器转储均不导出。

32 项既有原版/Python 对照加四项独立构造的 32/42 字节场景，共 36 项，
覆盖两个 image base、signed 非正长度、binary/NUL、跨页、alias、声明
长度边界和变更后的 guest 表；18 项拒绝检查确认全部 guest 页保持。
外部 provider 效果不在回滚范围，原生快照不进入语义模型。完整物理
stack/GP/FP/PAC ABI、独立 Python VM、剩余 VM 返回、完整 signer、真实
JVM/Android 与线上接受仍未验证。见
[MD5 文本 CRC 返回证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_md5_crc_return_dynamic_20261123.json)。

正式 capture 与默认离线验证均通过：1206 个观察点、36 项原版/Python
对照、18 项组件回滚检查和 69 项损坏证据拒绝检查。独立进程通过公开
`run()` 与 `validate()` 重新执行完整 ELF/Bionic 路径，所得 JSON 与冻结
证据逐字段一致。685 个仓库 Python 文件编译通过；公共扫描、三种错误
CLI 参数组合、冻结证据覆盖拒绝及拒绝前后 hash 不变、源码指纹、完整
前序结果相等、未写回输出过滤、原始输入/CRC/寄存器省略、静态范围
唯一性、LF/属性规则和空白检查均通过。46 个前序证据和 owner 文件保持
基线 hash；下一诊断 scope 调用和完整独立 signer 仍未验证。

2026-11-23：完整重验冻结的 1206 点 CRC 返回结果，执行完整 16 字节
tail wrapper `+0x288530 -> +0x26c858`。scope 存储为 `0x7004c660`，
输入对应保留的 MD5 对象 `0x136d9680`，复用 bucket 104 的既有 entry
`0x136d40e0`。没有新增 table publication；完整表和 global lock 保持。
观察点 26 完成构造字段写入后才解码 scope，保留四字节 padding；实际
Bionic 递归锁经 39 的 PLT 和 40 的 libc 入口执行，101 返回后 entry
由 `0x4000`/owner=0 变为 `0x4001`/owner=137。102 写回 lock result=0，
此前 sentinel 为 -233。112 返回 VM continuation，SP 与 X19-X29 恢复，
packed descriptor 保持。scope 和 entry 一直持锁到本检查点边界。

callback 后 VM 在第 522 点 `+0x17208c` 对 MD5 counter `0x136d8300`
执行一次四字节写入，计数从 1 减到 0；523 在 `+0x172090` 读取并核对
实际写回，随后重新保护该计数存储。只允许这一处已观察的计数更新，
其余存活区域持续保护。零计数后的存储仍未释放，不再将旧 pair 解码为
活跃拥有引用。初次私有 probe 将这次续段写入报告为保护冲突；补充原生
重跑独立读取写入前后值及下一调用参数，正式校验器据此限定写入与生命周期。

本段共 1249 个观察点，VM cursor 从 `+0x10a37c` 前进到 `+0x10a3bc`。
下一 descriptor `0x7004cc80` 经完整 12 字节 tail wrapper `+0x288610`
选择 `+0x32a264`，参数对应该零计数存储。静态代码表明目标转向 free
路由；该 VM call、wrapper 和 target 均未执行，没有实际 free。新增
分配/释放为零，malloc/free/gc/flush 保持 602/272/3/4；全部继承 JNI、
SVC 和显式服务账本保持，没有新增 provider 或导入绑定。前序 serializer
结果逐字段等于冻结 CRC case；allocator 前缀计数由最终原生计数减去
实际新增分配/释放事件得出，本样本增量为空。

18 项原版/Python 双基址对照覆盖 cold/warm、递归/saturated、跨页、
alias、已存在/缺失槽，以及独立构造的 bucket 104 former StringObject
存储重用；7 项拒绝检查核对 guest-page 回滚，外部 provider 效果不在
回滚范围。组件 allocator 为显式合成服务；原生快照不进入语义模型。
只公开哈希、已定义字段、关系及写入位置/宽度，不公开原始 word/CRC、
输入、identifier/seed、descriptor、分配内容、padding 或寄存器转储。
scope leave、计数/对象清理、完整物理 stack/GP/FP/PAC ABI、独立 owning
allocator、独立 Python VM、剩余 VM 返回、完整 signer、真实 JVM/Android
与线上接受仍未验证。见
[CRC 后诊断 scope 证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_crc_diagnostic_scope_entry_dynamic_20261123.json)。

正式 capture 与默认离线校验均通过：1249 个观察点、18 项原版/Python
对照、7 项组件回滚检查和 79 项损坏证据拒绝检查。独立进程通过公开
`run()` 与 `validate()` 重新执行完整 ELF/Bionic 路径，所得 JSON 与冻结
证据逐字段一致，包括持续持有的 scope 和 522/523 的引用计数转换。
686 个仓库 Python 文件编译、公共扫描、三种错误 CLI 参数组合、冻结
证据覆盖拒绝及拒绝前后 hash 不变、源码指纹、完整前序结果相等、scope/
counter 生命周期过滤、原始 word/CRC/寄存器省略、静态范围唯一性、LF/
属性规则和空白检查均通过。48 个前序证据和 owner 文件保持基线 hash；
下一计数存储释放、scope leave 和完整独立 signer 仍未验证。

2026-11-23：完整重验冻结的 1249 点 held-scope 前缀，执行完整 12 字节
tail wrapper `+0x288610 -> +0x32a264`。实际 free 参数是上一检查点已归零
的 counter 存储 `0x136d8300`；观察点 7 到达 `+0x347fa0`，8 进入匹配
Bionic `libc+0x1bac0`。从此入口起不再读取或解释该计数字段，snapshot
保留地址/宽度与生命周期标记，`counter_fields={}`。139 返回 VM
continuation `+0x16aa4c`，SP 和 X19-X29 恢复，packed descriptor 保持。
void free 不产生 packed 结果，不比较或公开物理返回 X0。

随后原版 VM 在 263 的 `+0x171268`，通过 `STR X15` 将旧 pair 的计数
指针槽 `0x7004c568` 写为 NULL；此前槽内容与已退休 counter 地址一致。
264 在 `+0x17126c` 读取实际写回并确认八字节全零，随后重新保护该槽。
该读取只针对仍有效的指针存储，不解引用已释放的 counter，也不把旧
pair 解释为活跃拥有引用。最初私有 probe 将这一处续段写入报告为保护
冲突；补充重跑实际核对前后字节和 NULL 关系，正式校验器仅允许这一
已确认位置/宽度/值的写入窗口。MD5 对象 `0x136d9680`、payload、scope
与 entry 仍完整；bucket 104 保持 `0x4001`/owner=137，表及 global lock
保持。新增分配为零、free 一次，malloc/free/gc/flush 为 602/273/3/4。
继承 JNI、SVC 和显式服务账本不变，没有新增 provider 或导入绑定。

本段共 966 点，VM cursor 从 `+0x10a3bc` 前进到 `+0x10a3e8`。下一
descriptor `0x7004cdf8` 经完整 12 字节 wrapper `+0x2884cc` 选择 MD5
StringObject 的 deleting destructor `+0x2484fc`；参数对应保留的对象，
该 VM call、wrapper 和 target 均未执行。对象/payload 删除和 scope
leave 尚未闭合。完整前序 serializer 结果与冻结 scope case 逐字段相等，
allocator 前缀计数由最终原生计数减去新增 free 事件得出。

20 项原版/Python 双基址对照覆盖 NULL/high/unaligned pointer、跨页、
alias 及显式 free provider 写入效果；新增四项独立四字节零计数场景，
含 packed-tail alias，比较 bookkeeping 移除与覆写字节。12 项拒绝检查
核对 guest-page 回滚，外部 provider 效果不在回滚范围。组件 free 为
显式合成服务，不声称独立 owning allocator 等价；原生快照不进入语义
模型。只公开哈希、已定义字段、关系及写入位置/宽度，不导出原始输入、
word/CRC、identifier/seed、descriptor、分配内容、padding 或寄存器
转储。完整物理 stack/GP/FP/PAC ABI、独立 Python VM、剩余 VM 返回、
完整 signer、真实 JVM/Android 与线上接受仍未验证。见
[CRC 后计数存储释放证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_crc_counter_free_return_dynamic_20261123.json)。

正式 capture 与默认离线校验均通过：966 个观察点、20 项原版/Python
对照、12 项组件回滚检查和 70 项损坏证据拒绝检查。独立进程通过公开
`run()` 与 `validate()` 重新执行完整 ELF/Bionic 路径，所得 JSON 与冻结
证据逐字段一致，包括 8/139 的 Bionic free 入口/返回及 263/264 的指针
清空写回。687 个仓库 Python 文件编译、公共扫描、三种错误 CLI 参数、
冻结覆盖拒绝及拒绝前后 hash 不变、源码指纹、完整前序结果相等、已退休
counter 与指针槽生命周期过滤、原始输入/CRC/寄存器省略、静态范围
唯一性、LF/属性规则及空白检查均通过。50 个前序证据和 owner 文件保持
基线 hash；MD5 对象删除、scope leave 和完整独立 signer 仍未验证。

2026-11-23：完整重验冻结的 966 点 counter-free 前缀，执行完整 12 字节
tail wrapper `+0x2884cc -> +0x2484fc`。deleting destructor 在观察点 10
调用 base destructor `+0x2484b8`，先释放 `0x136df180` 的 64 字节 payload，
再释放 `0x136d9680` 的 24 字节对象。实际匹配 Bionic free 入口分别为
21、166，返回分别为 152 的 `+0x2484e0` 和 297 的 VM continuation。
从各自 free 入口起，payload/object 的 fields 与内容摘要均停止读取，
后续 snapshot 对应字典为空；更早退休的 counter 字段始终不解码。

对象存储仍分配时，只允许析构代码的三次已定义字段写入：17 的 vtable
store、152 的 payload pointer clear、155 的八字节 scalar reset。153/156
分别核对实际写回；capacity 变为 0，原 length 字段写入 signed sentinel
-221，与 ELF `+0x6e208` 常量一致，不把该值作为可读 payload 长度使用。
payload free 返回到指针清空之间，只读取仍分配对象的字段位，不解引用
旧 payload 指针。166 进入对象 free 后也不再读取对象布局。297 返回时
SP 与 X19-X29 恢复、packed descriptor 保持；void 返回 X0 不导出或比较。

随后 VM 在 421 的 `+0x171268` 将旧 pair 的对象指针槽 `0x7004c560`
置为 NULL；观察器按实际指令解码源寄存器。422 在 `+0x17126c` 核对
实际八字节写回及整个 16 字节 pair 存储全零，随后重新保护该槽，不把
已释放 pair 解释为活跃拥有引用。scope 与 bucket 104 entry 保持持锁
`0x4001`/owner=137，表及 global lock 保持。新增 free 两次，无新增分配、
GC/flush 或 SVC；malloc/free/gc/flush 为 602/275/3/4。继承 JNI 和显式
服务账本保持，没有新增 provider 或导入绑定。完整前序 serializer 与
冻结 counter-free case 逐字段相等；前缀计数由最终原生计数减实际新增
事件重建，SVC proof 保留并核对实际前缀。

本段共 1181 点，VM cursor 从 `+0x10a3e8` 前进到 `+0x10a41c`。
下一 descriptor `0x7004cd70` 经完整 12 字节 wrapper `+0x288540`
选择 scope leave `+0x26c9d0`，参数对应该 active scope。该 VM call、
wrapper 和 target 均未执行；MD5 对象/payload 删除已闭合，scope leave
和剩余 VM 返回尚未验证。

20 项原版/Python 双基址对照覆盖 NULL/negative length、跨页、alias 和
显式 provider mutation；新增四项独立 length=32/capacity=64 场景，覆写
已退休 payload/object 字节并核对对象 free 前的重置状态。12 项拒绝检查
核对 guest-page 回滚，外部 provider 效果不在回滚范围。组件 free 为
显式合成服务，不声称独立 owning allocator 等价；原生快照不进入语义
模型。原始输入、word/CRC、identifier/seed、descriptor、分配内容、
padding 和寄存器转储不公开。完整物理 stack/GP/FP/PAC ABI、独立 Python
VM、完整 signer、真实 JVM/Android 与线上接受仍未验证。见
[CRC 后 MD5 对象删除证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_crc_md5_delete_return_dynamic_20261123.json)。

正式 capture 与默认离线校验均通过：1181 个观察点、20 项原版/Python
对照、12 项组件回滚检查及 76 项损坏证据拒绝检查。独立进程通过公开
`run()` 与 `validate()` 重新执行完整 ELF/Bionic 路径，所得 JSON 与冻结
证据逐字段一致，包括 payload/object 释放顺序及 421/422 的对象指针
清空。688 个仓库 Python 文件编译、公共扫描、三种错误 CLI 参数、冻结
覆盖拒绝及拒绝前后 hash 不变、源码指纹、完整前序结果相等、已退休
payload/object/counter 生命周期过滤、store 源寄存器解码与 NULL 写回、
原始输入/CRC/寄存器省略、静态范围唯一性、LF/属性规则及空白检查均
通过。52 个前序证据和 owner 文件保持基线 hash；scope leave、剩余 VM
返回及完整独立 signer 仍未验证。

### 2026-11-23：CRC/MD5 清理后的诊断锁释放

**Sample verified**：当前请求经 `+0x288540 -> +0x26c9d0` 进入匹配 Bionic
`pthread_mutex_unlock`。42 的观察显示 owner 137 清为零而状态仍为 `0x4001`，
45 显示状态改为 `0x4000`；55 返回到 VM，SP、X19-X29 和 packed descriptor
保持。从返回开始不再解码 scope 字段，释放后的 entry header 重新受写保护。
完整 MD5-delete 前序 serializer 逐字段一致，无新增分配、释放、SVC、JNI 或
显式服务效果。沿用既有锁模型和对照夹具，16 项双基址原版/Python 对照、
6 项 guest-page 回滚检查及 22 项损坏证据拒绝检查通过；未增加语义模型。

本段 635 个观察点将 VM cursor 从 `+0x10a41c` 推进至 `+0x10a43c`。下一处
descriptor 使用相同的 `+0x2884cc` 包装器，但目标为基础 StringObject 析构
`+0x2484b8`，此前 MD5 删除的目标则为 `+0x2484fc`。静态代码确认前者清理
payload/字段后返回，后者还会尾调用 object operator delete。不能仅凭包装器
地址推断对象所有权；下一参数的所有权及下一调用均未验证或执行。

新增验证器的状态和辅助方法以独立前缀命名，经 66 个前序类检查，无意外重名；
原有 owner 和冻结证据不改写。正式 capture、默认离线验证和完整 `--replay`
CLI 均通过，第二次 ELF/Bionic 执行所得完整 JSON 与冻结证据逐字段相等。
完整 VM 返回、独立 Python/Rust signer、真实 Android 和线上接受仍未验证。见
[诊断锁释放证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_crc_scope_leave_return_dynamic_20261123.json)。

### 2026-11-23：拼接临时字符串的基础析构与 JSON 边界

**Sample verified**：下一基础析构参数与早先拼接构造的 destination 完全一致，
是栈上 `0x7004d1d8` 的 42 字节临时字符串，payload 位于 `0x136df280`，
capacity 为 64。原版 `+0x2884cc -> +0x2484b8` 只释放 payload，未进入删除
析构 `+0x2484fc` 或 object operator delete。匹配 Bionic free 在 16 进入、
147 返回，随后清空 payload pointer；150 重置 scalar storage，151 核对
capacity=0、原 length 字段为析构 sentinel -221。154 返回 VM，SP、X19-X29
和 packed descriptor 保持。对象存储未被 free，生命周期结束后不再解码字段；
后续 storage hash 仅描述未类型化存储。payload 内容和内容摘要始终不导出。

本段 888 个观察点将 cursor 从 `+0x10a43c` 推进到 `+0x10a464`。新增一次
payload free，无新增 malloc、GC/flush 或 SVC；前序完整 scope-leave serializer
仍逐字段相等，其他被保留对象、缓存和已释放诊断锁保持。基础语义沿用既有
`destroy_string_object(delete_object=False)`，没有新建算法 owner。

下一 wrapper `+0x28883c` 的目标是 `+0x261404`，即 JSON 引用构造／解析入口，
并非 `+0x261350` 的数值追加。既有 empty-JSON 模型只覆盖 NULL source 和空对象
前缀；本次尚未证明实际 source、hidden-X8 output 或 parser 分支，调用保持未执行。
完整 VM 返回、独立 signer、真实 Android 和线上接受仍未验证。见
[临时字符串基础析构证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_crc_base_string_destructor_return_dynamic_20261123.json)。

规范 `--capture --compare-case` 与独立 ELF/Bionic 探针的完整 case 逐字段相等，
默认离线校验、16 项双基址原版／模型对照和 15 项损坏证据拒绝检查通过。前序
源码与冻结证据字节保持不变；4 种错误 CLI 参数、冻结覆盖拒绝和拒绝前后 hash
不变检查通过。687 个平台 Python 文件编译、工作区公共扫描通过。本检查点未
执行完整 `--replay` CLI；不把两次原生 case 对照扩大为完整独立 signer 验收。

### 2026-11-24：JSON 构造、全局整数与数值字段的连续原生窗口

**Sample verified**：一个有界窗口连续执行三个原版 VM 回调，共 4027 个观察点。
`+0x28883c -> +0x261404` 在 1605 返回：实际 source 是长度为 2 的空对象前缀，
descriptor +8 投影到 hidden X8 输出，+16 投影到 X0 source；两者均在实际入口核对。
输出包含新分配的 wrapper、计数为 1 的 counter，以及 type=64、child=NULL 的根节点。
根节点地址复用了已释放的临时字符串 payload 存储；只按新的存活分配账本解码 JSON，
不读取旧字符串字段。source 位于本次 image+0x3e1360，不据此断言它是文件内静态字面量。

`+0x28863c -> +0x1c3018` 在 2180 返回，实际 unsigned X0 等于入口全局
`+0x37a794` 的 word，packed +8 仅写四字节，其余 44 字节和全局值保持。
共享包装器 `+0x288648` 原先触发早期时间探针的无条件断点；本窗口只对这个已核实目标
跳过旧研究断点，并核对实际 X8、descriptor 首字及记录目标相等，没有填入猜测返回值。
五项局部边界检查覆盖已知目标放行、其他目标停止及实参不匹配拒绝，前序保存标记保持。

`+0x288854 -> +0x261350` 的数值字段插入在 3588 返回，接收对象指针等于刚构造的
JSON wrapper。三个回调均恢复 SP 和 X19-X29。本窗口观察到原版数值插入返回；未额外
证明当前全局 word 经中间 VM 浮点转换后与节点 double 的逐值关系。既有数值语义模型
仅由独立组件对照验证，不把本次原生输出用作模型输入。

第四个 descriptor 在 4023 出现，cursor 为 `+0x10a4dc`，仍使用 `+0x28863c`，但
目标变为 `+0x1c3024`。VM call 和 wrapper 已进入；4027 在 `+0x288648` 的 BLR 前
主动停止，target 未执行、未返回。该目标已有读取 `+0x37a790` 的模型，本窗口未放行；
不能把四个观察到的边界计为四个完成回调。

完整临时字符串基础析构前序 serializer 逐字段一致；前缀计数从最终原生账本减实际
新增事件重建。新增 7 次分配、1 次释放，malloc/free/gc/flush 为 609/277/3/4；
没有新增 SVC、JNI 或实际导入绑定。`pthread_mutex_init` 与 bounded strlen 沿用已有
provider；预备的匹配 Bionic strncmp bridge 未被调用。诊断表等保留区域的实际写入
按窗口记录，不把前序检查点的状态误当成后续永久不变状态。

空 JSON、全局 u32 和选定数值插入路径共 52 项双基址原版／模型对照、42 项拒绝及
guest-page 回滚检查通过。组件分配服务为显式合成效果，外部 provider 效果不在
guest-page 回滚范围内；不宣称完整 JSON parser、完整物理 ABI 或独立 owning allocator
已经恢复。只新增一份连续窗口验证器与紧凑证据，不发布原始输入、源内容或其摘要、
word 值或其摘要、packed descriptor 原文、分配内容、寄存器转储及逐指令 trace。
见 [JSON 连续窗口证据](../platforms/bytedance/tomato/evidence/vm9_native_171_json_suffix_window_dynamic_20261124.json)。

完整 VM 后缀返回、独立 Python/Rust signer、真实 Android/JVM 与线上接受仍未验证。

规范 `--capture --compare-case` 和默认离线校验通过；正式公开 case 与独立原生探针的
脱敏投影逐字段一致，52/42 项组件结果也与独立运行一致。14 项损坏证据拒绝、4 种错误
CLI 参数、5 项旧断点边界、6 个组件入口签名及冻结覆盖拒绝检查通过；拒绝覆盖前后
源码和证据 hash 保持。1444 个前序基线文件字节不变，基线内仅追加研究日志和新文件
属性规则。688 个平台 Python 文件编译、Rust 现有 4 项测试通过。本检查点未另行执行
完整 `--replay` CLI；扫描器单元测试仍受已确认的临时 Git 创建权限限制，本轮未重跑，
不记为通过。

### 2026-11-24：两条全局整数到 JSON 数值节点的数据关系

**Sample verified**：补齐上一窗口未验证的数值关系，并连续执行第二个全局 getter
及第二次数值插入。两条路径均在内存中核对 getter 的 unsigned word、VM 转换源、
double 写回、packed +24、实际 callee D0，以及最终 type=8 节点的 +48 字段；数值、
数值内容摘要、字段名及其内容摘要不导出，也不以原生页或当前值初始化独立 Python VM。

第一条来源为 image+0x37a794。前序窗口的 2825 在 `+0x17079c` 执行 `LDR S0`，
2827 的 `+0x1707ac` 执行 `UCVTF D0,D0`，2830 在 `+0x1707f8` 写回 double。
核对转换前 D0 是四字节源值的零扩展，转换后与该 unsigned uint32 的精确 binary64
表示相等；3198 的 packed 参数及实际 callee X0/X1/D0 保持该关系，3588 返回时
节点 `0x136df180` 的 double、int32 饱和字段、owned key 和一字节 success 写回均相符。

保留原窗口在 `+0x288648` 的完整停止记录后，从已进入的包装器 frame 继续执行
`+0x1c3024`，真实读取 image+0x37a790；第 8 个新观察点返回，只有 packed +8 的
四字节结果改变，其余字节和源全局保持。第二次转换在新窗口 578 读取源值，897
进入 `+0x288854 -> +0x261350`，1290 返回并核对第二个节点 `0x136df240`。
根仍为新 JSON 根 `0x136df280`；首节点 64 字节除 next/prev 追加链接外保持，
第二个节点的 double 和饱和 int32 与第二个 getter 对应，字段名副本与入口内容相等。
正式验证器另外要求节点及字段名存储均来自本次插入调用内的分配，并仍在存活账本中。

新后缀共 1725 个观察点、两个返回回调。新增 64/5 字节两次分配，没有新增 free、
GC/flush、SVC、JNI 或导入绑定；malloc/free/gc/flush 为 611/277/3/4。最终计数减去
实际新增事件后，完整前序 JSON 窗口 case 逐字段相等；前序观察记录保留在原边界，
不把后续追加后的对象状态误写回历史证据。新状态经 69 个前序类检查，无意外重名。

1725 在 VM cursor `+0x10a528` 停于下一个 VM call 之前，wrapper 为 `+0x28863c`，
target 为环境辅助入口 `+0x204e50`；VM call、wrapper 和 target 均未执行。该辅助
入口可能进入嵌套 VM，本窗口按两个新回调的预算停止，没有补入任何猜测返回值。
现有 `verify_vm9_second_environment_helper_fresh_20261016.py` 的原生对照从
`+0x204eac` 开始检查返回段；不能仅凭这个夹具把 `+0x204e50` 的整个调用视为已覆盖。

沿用既有整数转换、getter 和 JSON 数值模型；原生当前值仅用于路径内关系断言，
模型对照使用独立声明的合成输入。新证据选取 16 项双基址 abstract/backed 转换
对照、16 项第二 getter 对照及 6/10 项拒绝检查；父证据的 JSON 组件对照按源指纹
复用。另在本地执行完整 32 项转换对照；合成核对逻辑拒绝九类源值、转换、参数、
节点数值、字段复制、生命周期及追加链接损坏。这些检查不等于真实 JVM/Android、
完整浮点指令族、完整物理 ABI 或独立 signer 验收。见
[两条数值数据关系证据](../platforms/bytedance/tomato/evidence/vm9_native_171_json_field_flow_dynamic_20261124.json)。

完整 VM 后缀返回、独立 Python/Rust signer 与线上接受仍未验证。

规范 `--capture --compare-case` 与默认离线校验通过，公开 case 与独立原生探针逐字段
一致；32 项组件对照、16 项拒绝检查也与独立运行的相应结果一致。16 项损坏证据拒绝、
四种错误 CLI 参数、四个组件调用签名及冻结覆盖拒绝检查通过，拒绝前后源码和证据
hash 保持。1447 个前序基线文件字节不变，仅追加研究日志及新文件属性；689 个平台
Python 文件编译和 Rust 现有四项测试通过。本检查点未额外执行完整 `--replay` CLI；
扫描器单元测试的临时 Git 创建权限限制仍存在，本轮未重跑，不记为通过。

### 2026-11-24：环境辅助函数真实入口、嵌套 VM 与外层返回

**Sample verified**：当前受控路径从 `+0x28863c -> +0x204e50` 进入辅助函数，执行
独立嵌套 VM 后返回外层 VM。不能将这一结果扩大为真实 Android/JVM：内部
`+0x205058 -> +0x26edc4` 明确沿用既有受控 JNI 获取服务，仅写 output pair 的
前八字节、保留后八字节并返回声明的 status=0，原始获取函数体未执行。

新窗口 6 到达 helper 入口，SP 为 `0x7004b920`；28 在 `+0x204ea8` 核对调用
`+0x168324` 的实际 X0-X4、三个已定义 descriptor word、`0x500` 字节局部 frame
及 TLS canary。字节码为 `+0x8a040`，callback sentinel 为 `+0x2050e4`。144 在
`+0x1684f0` 核对独立 VM state `0x7004b7d0`、backing `0x7004b7d8` 与七个明确
初始化的槽 0/4/5/6/7/29/31；其他槽和尚未写入的 result word 不填零、不解释或导出。

外层调用内观察到四个内部回调：受控 JNI 获取、`+0x248344` 字符串构造、
`+0x26e9e0` 日志函数，以及 `+0x2484b8` 基础析构。四次均返回，嵌套 callback
SP 为 `0x7004b2a0`；独立 frame 栈避免将内部的共享 VM return PC 误认为外层返回。
本次未观察到 decode-wrapper 调用，不据缓存路径推断其他冷分支已覆盖。

14390 在 `+0x204eac` 回到辅助函数的返回段，此时 result local 仍有效，读取其
四字节结果用于内存中关系核对。14402 回到外层 VM，核对 unsigned X0 与该 word
相等，packed +8 仅写四字节，其他 44 字节、SP 和 X19-X29 保持。不在 helper frame
结束后重新解码 local result。已有 JSON wrapper、counter、根、两个节点及 owned
key 全程受保护，停止时逐字节保持；原生写入观察器未记录对这些存活区域的写入。

共 15291 个观察点，完成一个外层辅助调用及四个内部回调。新增 8 字节分配一次并
匹配释放，没有新增 GC/flush、SVC、JNI 分派或 provider；受控获取服务的再次使用
单独记录。malloc/free/gc/flush 为 612/278/3/4。减去实际新增分配事件后，完整前序
两字段 case 逐字段相等；原有源码、模型和冻结证据未改写，新状态经 70 个前序类
检查无意外重名。解码内容、临时分配内容、辅助结果值及其摘要、寄存器转储不导出。

15291 停在 cursor `+0x10a558` 的下一个外层 VM call 前，目标为
`+0x288854 -> +0x261350`；call、wrapper 和 target 均未执行。辅助结果经转换进入
第三个 JSON 数值节点的逐值关系尚未核对。整个辅助路径的实际返回已在本次受控
样本中观察到，原来的返回段夹具仅用于独立的 epilogue 对照，不再代替入口验证。

8 项双基址完整 caller frame/32 个 backing word/五个 VM 参数对照和 12 项返回段
对照，以及 8/3/14 项 caller、wrapper 和 return 拒绝及回滚检查通过。另有九项
合成分支、provider、SVC 和保留存储边界检查；合成检查不代替原生执行。见
[环境辅助入口证据](../platforms/bytedance/tomato/evidence/vm9_native_171_environment_entry_dynamic_20261124.json)。

完整独立 Python/Rust signer、真实 ART/JVM/Android、完整物理 ABI 与线上接受仍未验证。

规范 `--capture --compare-case` 和默认离线校验通过，公开 case 与独立原生探针逐字段
一致，20 项组件结果及 25 项拒绝检查也与独立运行一致。18 项损坏证据拒绝、九项
边界检查、四种错误 CLI 参数及冻结覆盖拒绝检查通过；拒绝覆盖前后源码和证据 hash
不变。1449 个前序基线文件字节保持，基线内仅追加研究日志和新文件属性规则；690
个平台 Python 文件编译及 Rust 现有四项测试通过。本检查点未额外执行完整
`--replay` CLI；扫描器单元测试仍受已确认的临时 Git 创建权限限制，本轮未重跑，
不记为通过。

### 2026-11-24：辅助结果与第三个全局整数进入第三、第四个 JSON 数值节点

**Sample verified**：在同一窗口连续完成第三次数值追加、`+0x1e53d0` 全局 getter
和第四次数值追加，共 4205 个新观察点。完整环境辅助前序 case 保持逐字段一致；
原始 JNI 获取函数体仍由前序声明的受控服务替代，不据这次数据关系推断真实 ART/JVM。

辅助结果在前序 14390 的 `+0x204eac`、helper frame 仍有效时复制，14402 已核对
实际 W0 和 packed +8 的四字节写回；frame 返回后不再重新读取 local result。
14972 在 `+0x17079c` 核对该值进入转换源，随后核对 D0 零扩展、`UCVTF D0,D0`
的精确 binary64 及 `+0x1707f8` 写回。新窗口 1 的 packed +24 和实际 X0/X1/D0
延续该关系，394 返回时第三个节点 `0x136df2c0` 的 double、int32 饱和字段和 owned
key 均相符，成功结果只写 packed +32 的一个字节，其他 47 字节保持。

829 经 `+0x28863c -> +0x1e53d0` 读取 image+0x3d60d4，840 返回，实际 unsigned
X0、四字节 packed 结果和入口全局值相符，其余 descriptor 字节与全局保持且无分配。
1410 再次核对转换源；1729 经 `+0x288854 -> +0x261350` 追加第四个数值，2509
返回并核对新节点 `0x136df300`。两次追加均恢复 SP、X19-X29；当前值只参与原生
路径内关系断言，不以原生页或当前值初始化独立 Python VM。

追加核对扩展为非空子链：第三次追加前有两个节点，第四次前有三个。首节点仅允许
prev 更新到新尾节点，旧尾仅允许 next 指向新节点，其余旧节点、数值字段和 owned
key 字节保持；root、wrapper、counter 存储保持。新节点和字段名副本必须在本次
调用内产生且仍为存活分配，不能沿用早先已释放或同址复用对象的类型解释。

新增分配顺序为 64/5/64/4 字节，无新增 free、GC/flush、SVC、JNI 效果或 provider；
malloc/free/gc/flush 为 616/278/3/4。第三个字段名副本复用上一窗口已释放的
8 字节临时字符串 payload 地址 `0x136d8310`，按本次 5 字节新分配核对内容及归属，
不再把它解释为旧 StringObject payload。源值、源值摘要、字段名内容及其摘要、
分配内容和寄存器转储不导出。新状态经 71 个前序类检查，无意外重名。

4205 在 VM cursor `+0x10a760` 停于 `+0x28887c -> +0x256f58` 之前，VM call、
wrapper 和 target 均未执行。它是后续串行原子字段读取边界，当前窗口未核对该
receiver 的归属、读取值或后续有符号浮点转换，不把现有组件覆盖扩大为当前路径已验证。

8 项双基址两／三节点、zero／uint32-max 追加对照、16 项第三 getter 对照及 16/10
项拒绝和 guest-page 回滚检查通过。组件分配服务仍为显式合成效果；外部 provider
效果不在 guest-page 回滚范围。另用声明的合成链检查 1/2/3 个已有节点，并拒绝
16 类旧节点、字段名、链接、数值、生命周期、分配代次、counter 或 padding 损坏。
见 [辅助调用后的两条数值关系证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_environment_fields_dynamic_20261124.json)。

完整独立 Python/Rust signer、真实 ART/JVM/Android、完整物理 ABI 与线上接受仍未验证。

规范 `--capture --compare-case` 与默认离线校验通过，公开 case 与独立原生探针逐字段
一致；24 项组件对照及 26 项拒绝／回滚结果与独立报告一致。18 项损坏证据拒绝、
三个合成链正例及 16 类损坏检查、四种错误 CLI 参数和冻结覆盖拒绝检查通过，
拒绝覆盖前后源码与证据 hash 不变。1451 个前序基线文件字节保持，基线内仅追加
研究日志和新文件属性规则；71 个祖先类状态检查、691 个平台 Python 文件编译和
Rust 现有四项测试通过。本检查点未额外执行完整 `--replay` CLI；扫描器单元测试
仍受已确认的临时 Git 创建权限限制，本轮未重跑，不记为通过。

### 2026-11-24：registry 原子字段经无符号转换进入第五个 JSON 数值节点

**Sample verified**：从保留的四字段检查点继续，原生执行
`+0x28887c -> +0x256f58` 和一次 `+0x288854 -> +0x261350` 数值追加，
共 2845 个新观察点、两个完整回调。完整辅助调用后两字段前序 case 逐字段一致。
原始 JNI 获取函数体仍由前序声明的受控服务替代，不据此推断真实 ART/JVM/Android。

原子入口的 receiver 为 `0x136e0000`，与前序 `hash_registry_root`、树查询及整数查询
的接收对象相同，并属于同址 320 字节存活分配，与 JSON root 有区别。观察点 1 的
cursor 为 `+0x10a760`，实际 X0 和 wrapper 返回地址相符，`+0x256f5c` 的 `LDAR W0`
地址等于 receiver+0x138。12 返回，unsigned X0 和 packed +16 四字节写回等于入口
字段；其余 descriptor 字节、接收对象前 316 字节、JSON wrapper/counter/root、四个
原有节点及 owned key 字节保持，getter 内无分配或释放。此处只证明串行观察结果，
不证明 acquire/release 并发内存语义。

657 在 `+0x17079c` 核对转换源，随后核对零扩展、`+0x1707ac UCVTF D0,D0`
的精确 binary64 及 `+0x1707f8` 写回。1030 的 cursor 为 `+0x10a798`，实际 X0/X1/D0
与 packed 参数及转换结果相符；1858 返回，第五节点 `0x136df340` 的 double、
int32 饱和字段、owned key 和一字节成功写回均相符。旧首节点 prev 与旧尾节点 next
仅更新为新节点，其余旧节点及字段名字节、root/wrapper/counter 保持；新节点与字段名
副本必须来自本次调用内的新分配并仍存活。源值仅用于原生路径内关系断言，不以原生
快照初始化独立 Python VM；源值、源内容摘要、字段名内容及摘要和寄存器转储不导出。

此前根据后续独立组件预判本字段采用 signed int32，首次探针未观察到有符号转换，
在公共浮点 store 前拒绝继续。原生轨迹明确走 UCVTF，因此修正为复用既有无符号
转换和数值追加观察器，不将已通过的独立有符号组件对照当成本字段或下一字段的证明。

新增 64/4 字节分配各一次，无新增 free、GC/flush、SVC、JNI 效果或 provider；
malloc/free/gc/flush 为 618/278/3/4。2845 停在 cursor `+0x10a7d0` 的下一次
`+0x288854 -> +0x261350` 之前，descriptor 为 `0x7004ca20`；该 VM call、wrapper
与 target 均未执行。下一数值字段的来源及其后续转换尚未建立完整关系。

18 项双基址原子 getter 对照、16 项无符号转换对照和 8 项四节点追加对照通过；
14 项 getter 拒绝／guest-page 回滚及六项浮点操作拒绝检查通过。组件输入均为声明的
合成输入，分配服务为显式合成效果；四个转换及四个第五节点合成正例、五类转换损坏
和 16 类节点／字段名／链接／生命周期／分配代次／padding 损坏检查通过。
见 [原子字段与第五数值节点证据](../platforms/bytedance/tomato/evidence/vm9_native_171_atomic_numeric_field_dynamic_20261124.json)。

完整独立 Python/Rust signer、真实 ART/JVM/Android、完整物理 ABI、并发语义与线上接受仍未验证。

### 2026-11-24：延续 VM 标量进入第六个 JSON 数值节点

**Sample verified**：从已验证的原子字段和第五节点检查点继续，三个数值 callback 均返回，
新增 4225 个指令观察点；第五节点之后的 VM 标量经原生转换写入第六节点，完整环境前序
case 逐字段一致。接收字段在 VM 源区域 `+0x17079c` 的观察点 2064 被读取，零扩展后经
`+0x1707ac UCVTF D0,D0` 转成精确 binary64，并在 `+0x1707f8` 写回。callback 参数
在 cursor `+0x10a7d0` 的观察点 2845 与转换结果相符；第六节点 `0x136df380` 在追加前
已有五个子节点，完成观察点为 3238。节点 double、
int32 饱和值、owned key 和一字节成功写回相符；已有节点及 owned key 只发生尾部链
接更新，root/wrapper/counter 保持。新节点和 key 必须是本次调用新分配并仍存活。

当前公开证据只证明这个 VM source word 到第六节点的关系，不把它误称为新的 getter；
其更早的业务来源和含义仍未知。下一次数值追加在观察点 4225、cursor `+0x10a808`
停住，descriptor `0x7004ca20`，wrapper/target `+0x288854 -> +0x261350` 均未执行。

新增分配为 64/4/64/3 字节，无新增 free、GC/flush、SVC、JNI 效果或 provider；
malloc/free/gc/flush 为 620/278/3/4。12 项 getter、16 项无符号转换和 8 项五节点
追加对照，以及 14/6 项拒绝／回滚检查沿用前一公开检查点；本轮另有八项两基址五节点
追加对照，使用 zero、one、signbit、u32max 声明输入。完整 signer、Android、物理 ABI、
并发 acquire/release 语义和线上接受仍未验证。JNI 获取函数体仍由已声明的受控服务替代。

规范 `--capture --compare-case` 和默认离线校验通过，公开 case 与私有原生重放逐字段
相同，42 项前序组件、20 项前序拒绝检查和八项新增五节点追加结果一致；14 项损坏证据
拒绝、四种错误 CLI 参数及冻结覆盖拒绝检查通过，拒绝覆盖前后源码和证据 hash 不变。
1534 个 tracked 基线文件中 1532 个字节保持，基线内仅追加研究日志和新文件属性规则。
73 个祖先类状态检查中新增 `_jan_next_` 状态无冲突；新增源码语法检查通过。本检查点
未额外执行完整 `--replay` CLI、Rust 测试或扫描器单测；扫描器单测仍受已确认的临时 Git
创建权限限制，不记为通过。
见 [第六数值节点证据](../platforms/bytedance/tomato/evidence/vm9_native_171_sixth_numeric_field_dynamic_20261124.json)。

规范 `--capture --compare-case` 及默认离线校验通过，公开 case 与独立原生探针逐字段
一致，42 项组件对照和 20 项拒绝结果也与独立报告一致。22 项损坏证据拒绝、公开版
八个合成正例及 21 项损坏检查、四种错误 CLI 参数与冻结覆盖拒绝检查通过；拒绝覆盖
前后源码与证据 hash 不变。72 个祖先类检查无新状态重名，新增验证器语法检查通过；
1530 个前序基线文件字节保持，基线内仅追加研究日志和新文件属性规则。本检查点
未额外执行完整 `--replay` CLI，Rust 测试未重跑；扫描器单元测试仍受已确认的临时
Git 创建权限限制，本轮未重跑，不记为通过。


### 2026-11-24：保留完整第六检查点，验证第七数值节点

**Sample verified**：在第六字段检查点的停止入口继续一次原生数值追加，使用独立
`_j7_` 观察状态，保留完整第六字段 case 并在结束时逐字段核对相等。前序仍停在其
原有的 4225／`+0x10a808` 边界，前序 callback 的未执行状态也保持；本轮实际执行
单独记录在新窗口，不能通过覆盖前序流或回填 done 状态满足前序检查。

第七字段的四字节 VM 源在前序窗口观察点 3444 的 `+0x17079c` 读取，核对加载后的
D0 零扩展、`+0x1707ac UCVTF D0,D0` 的精确 binary64，以及 `+0x1707f8` 写回。
源字节仅参与原生路径内关系断言，不用于初始化独立 VM，也不导出值或值摘要；其更早
的业务来源及含义仍未知。新窗口 1 在 cursor `+0x10a808` 经
`+0x288854 -> +0x261350` 调用，实际 X0/X1/D0 与 packed 参数及转换结果相符。
390 返回，第七节点 `0x136df3c0` 的 double、int32 饱和值、owned key 和一字节成功
写回均相符，SP、X19-X29 恢复。追加前有六个旧节点，旧首节点 prev 与旧尾节点 next
只更新为新节点，其余旧节点完整字节和 owned key 保持；root/wrapper/counter 保持，
新节点与 key 是本次调用内新分配且仍存活。

新增窗口共 958 个观察点，新增分配 64/4 字节各一次，无新增 free、GC/flush、SVC、
JNI 效果或 provider；malloc/free/gc/flush 为 622/278/3/4。958 停在下一次 VM call
之前：cursor `+0x10a828`，descriptor `0x7004ca60`，
`+0x288820 -> +0x258bac`（CRC 入口）。该 VM call、wrapper 和 target 均未执行；
不能据静态存在的后续有符号转换指令推断当前路径已执行该转换或取得 CRC 返回值。

新增八项双基址六节点追加 native/model 对照覆盖 zero、one、signbit、u32max，
比较完整声明内存和分配效果。另有四个无符号转换、四个七节点追加合成正例，以及五类
转换损坏和 16 类节点／字段名／链接／生命周期／分配代次／padding 损坏拒绝检查。
前序组件证据通过冻结内容摘要引用，本轮不重复执行，也不计为新增测试。新状态经
74 个祖先类检查，无意外重名。

结论仍限于声明受控样本：原始 JNI 获取函数体由前序受控八字节 env 写入服务替代；
真实 ART/JVM/Android、完整物理 ABI、并发 acquire/release、完整独立 signer 和线上
接受仍未验证。
见 [第七数值节点证据](../platforms/bytedance/tomato/evidence/vm9_native_171_seventh_numeric_field_dynamic_20261124.json)。

规范 `--capture --compare-case`、默认离线校验和独立结果一致性检查通过；完整第六字段
case 逐字段相等，八项新增组件结果与独立报告一致。20 项损坏证据、四种错误 CLI、
冻结覆盖拒绝及拒绝前后 hash 保持检查通过；公开版八个合成正例和 21 项损坏检查
通过。1536 个 tracked 基线文件中 1534 个字节保持，仅日志及新文件属性规则变更。
本轮未额外运行完整 `--replay` CLI、Rust 测试或扫描器单元测试；已知临时 Git 创建
权限限制下的扫描器单测未重试、不记为通过。


### 2026-11-24：原生 CRC 返回经有符号转换进入第八数值节点

**Sample verified**：在第七字段检查点的停止入口继续原始
`+0x288820 -> +0x258bac -> +0x24b298` CRC 路径，再完成一次数值追加；新增
3016 个观察点、两个 callback 返回。第七字段完整 case 逐字段相等，原有 958／
`+0x10a828` 未执行边界保持；本轮实际执行记录在独立 `_c8_` 状态。

CRC receiver 为 `0x136d9640`，与前序 `_idctor_object`、`_idref_string` 和
`_pair_first` 地址相同；StringObject 头检查通过，payload `0x136d4050` 属于同址
37 字节存活分配。原生 core 的 X0 和 W1 等于当前 payload 地址和 36 字节长度，
在 `+0x24b2b0` 观察到恰好 36 次、逐地址递增的单字节读取。guest `+0x96144`
的 1024 字节查找表与独立生成的标准 reflected CRC32 表相同；本次 native 返回、
guest-table 计算和 binascii 的关系仅在内存中比较，不导出输入内容、CRC 或其摘要。

CRC 内对源对象、已消费 payload、查找表及七个 JSON 节点／owned key 的写入均拒绝；
277 返回时逐字节保持，allocator ledger 保持。wrapper 在 `+0x288830` 只写
packed +16 的四字节结果，实际 unsigned X0 与写回一致；其余 44 个 descriptor 字节、
SP 和 X19-X29 保持。保留的是本次对象及当前存活分配关系，不据旧地址推断其他
分配代次或业务语义相同。

901 在 `+0x1707d8` 核对 VM 转换源等于 CRC 写回四字节，随后核对加载上半部清零、
`SSHLL` 的 signed int32 扩展、`+0x1707e0 SCVTF D0,D0` 的精确 binary64 和
`+0x1707f8` 写回。1220 在 cursor `+0x10a85c` 调用
`+0x288854 -> +0x261350`，实际 X0/X1/D0 与 packed 参数及转换值相符；2000 返回，
第八节点 `0x136df400` 的 double、signed int32 字段、owned key 及一字节成功写回
相符。旧首节点 prev 和旧尾节点 next 只追加新节点，其余七个节点与字段名、
root/wrapper/counter 保持；新节点与 key 必须是调用内新分配并仍存活。

新增分配 64/3 字节各一次，无新增 free、GC/flush、SVC、JNI 效果或 provider；
malloc/free/gc/flush 为 624/278/3/4。3016 停于下一次 VM call 前，cursor
`+0x10a9e0`、descriptor `0x7004cdf8`、wrapper/target `+0x2884cc -> +0x2481ac`。
该字符串构造入口的 VM call、wrapper 和 target 均未执行；不把跳过的其他静态分支
或更晚的字段作为本次执行覆盖。

独立组件对照包含 32 项 CRC、20 项 signed int32 转换和八项七子节点追加，共 60 项
原生／模型对照；CRC 的 18 项拒绝及页面回滚、六项不支持浮点操作拒绝通过。CRC
覆盖二进制 NUL、负长度、跨页、别名和变化的 guest 表；有符号转换覆盖极值、-1 与
高位干扰输入。另有四个转换、四个第八节点追加合成正例，以及五类转换和 16 类追加
损坏拒绝。新状态经 75 个祖先类检查无意外重名，前序冻结组件仅引用，不重复计为新增。

结论限于声明受控样本：原始 JNI 获取函数体仍由前序受控八字节 env 写入服务替代；
真实 ART/JVM/Android、完整物理 ABI、并发 acquire/release、完整独立 signer 和线上
接受仍未验证。输入字符串的业务含义不据指针关系扩大解释。
见 [CRC 与第八数值节点证据](../platforms/bytedance/tomato/evidence/vm9_native_171_crc_eighth_numeric_dynamic_20261124.json)。

规范 `--capture --compare-case`、默认离线校验和最终完整性检查通过；公开 case 与
独立原生探针逐字段相等，完整第七 case 保持，60 项新增组件和 24 项拒绝结果与独立
报告一致。26 项损坏证据拒绝、四种错误 CLI、冻结覆盖拒绝和拒绝前后 hash 保持
检查通过；公开版八个合成正例及 21 项观察器损坏检查通过。1538 个 tracked 基线文件
中 1536 个字节保持，基线内仅追加日志和新文件属性规则。75 个祖先类状态名检查与
新增源码语法检查通过。本轮未额外执行完整 `--replay` CLI、Rust 测试或扫描器单测；
已知临时 Git 创建权限限制下的扫描器单测未重试、不记为通过。


### 2026-11-25：九个全局数值与 warm TLS 拼接为 libc++ 数值字符串

**Sample verified**：从第九个 JSON 字符串节点后的原停止入口继续，执行原始
`+0x2888f4 -> +0x28794c` 数值字符串包装器；新增 4549 个观察点，3014 返回 VM，
完整九节点 JSON case 在减去本次分配器增量后逐字段相等。入口 cursor `+0x10aabc`、
descriptor `0x7004c970`，包装器仅向原函数传入 output descriptor 和 receiver；
wrapper LR 返回 `+0x288904`，不把 CPU X0 误解为对象返回值。

这是独立的 24 字节 libc++ 字符串布局，不复用 Medusa StringObject。原始路径先做
reserve(128)，分配 144 字节、usable capacity=143，并建立空 long descriptor/NUL。
随后按顺序在 `+0x2879a0` 读取 `+0x3d1988..+0x3d19a8` 的九个 `u32` 全局字，
每个经 `+0x32baa4` 转成无符号十进制临时字符串；第十个输入来自既有 warm TLS
getter（控制块 `+0x382920`、index=5、匹配 libc `pthread_getspecific`）。
十个临时字符串均以实际 NUL 终止内容核对，九个全局部分和最后 TLS 部分各自追加
到同一缓冲区，中间使用 `|`；未公开数值、字符串内容或摘要。

本样本最终拼接长度=37，独立无符号十进制 join 逐字节相等。第一次缓冲区保持
long 表示；之后 `+0x287a08` 触发 reserve(0) 收缩，旧 144 字节分配释放，新分配
48 字节（usable=47）成为最终 payload。最终 descriptor、payload NUL、packed 24
字节、相邻八字节、九个 JSON 节点／owned key、CRC/TLS/格式化源及 SP/X19-X29 均
保持；清理阶段 19 次临时字符串析构调用的返回路径已观察。

本轮实际新增 alloc 144、48 和 free 一次；无新增 allocator GC/flush、SVC、JNI
效果、provider 或导入绑定，malloc/free/gc/flush 为 635/284/4/4，显式服务计数
保持。原始匹配 Bionic malloc/free、warm emutls/TLS body 均执行；输出内容不作为
VM 模型输入。下一 callback 尚未执行，当前结论仅覆盖声明受控样本。

本轮重跑相关既有数值字符串组件 30 项双基址原生/model 对照和 34 项拒绝／页面
回滚检查；覆盖短长边界、全位值、高位值、跨页、provider 变动和源变动。新增观察器
七项描述符正例、两项描述符拒绝、两项读取正例和九类读写损坏拒绝通过；新增状态经
80 个祖先类检查无重名，核心模型、祖先验证器与冻结证据未改写。

公开输出不含输入、字段名、数值、分配内容、格式内容或其摘要，也不含 GP/FP 转储。
原始 JNI 获取函数体仍由受控八字节 env 写入服务替代；真实 ART/JVM/Android、完整
物理 ABI、并发语义、完整独立 signer 和线上接受均未验证。见 [数值字符串证据]
(../platforms/bytedance/tomato/evidence/vm9_native_171_post_json_numeric_string_dynamic_20261125.json)。

规范 `--capture --compare-case`、默认离线校验和最终完整性检查通过；公开 case 与
独立探针逐字段相等，30 项组件和 34 项拒绝结果一致。24 项损坏证据、四种错误 CLI、
冻结覆盖拒绝及拒绝前后 hash 保持检查通过。1548 个 tracked 基线文件中 1547 个
字节保持，基线内仅追加日志和新属性规则；80 个祖先类状态名与源码语法检查通过。
本轮未额外执行完整 `--replay` CLI、Rust 测试或扫描器单测；已知临时 Git 创建权限
限制下的扫描器单测未重试、不记为通过。


### 2026-11-24：八个 JSON 节点之后的原始默认字符串构造

**Sample verified**：从 CRC／第八字段检查点的原停止入口继续，完成一次原始
`+0x2884cc -> +0x2481ac` 默认 StringObject 构造，共 1151 个新观察点；完整
CRC／第八字段 case 在减去本次分配后逐字段相等，前序未执行的 callback 边界保持。
新窗口只执行明确允许的默认构造，遇到其他 callback 在 VM call 前停止。

入口 cursor `+0x10a9e0`，descriptor `0x7004cdf8`，实际 X0 为
`0x7004c470`，tail wrapper 的 LR 指向 VM resume。原始构造读取 ELF
`+0x6e168` 初始描述符并写 vtable／capacity=8／length=0；随后实际进入 malloc PLT
和匹配 Bionic malloc body，请求八字节。新分配 payload `0x136d8340` 属于当前调用
内的存活分配。观察点 583 返回，X0 等于 payload 地址，不把此指针解释为额外状态码。

原始函数按顺序写对象 vtable 八字节、初始描述符八字节、payload 指针八字节及
payload 首字节 NUL。逐写入位置及宽度核对通过，payload 后七字节保持，object
后邻八字节和 descriptor 全 48 字节保持，SP 与 X19-X29 恢复。CRC 输入对象、已消费
payload、查找表、八个 JSON 节点及 owned key 在整个窗口写保护并于停止时逐字节
保持；构造后的字符串对象和八字节 payload 也加入保留集合。对象地址仅作为本次
写入目的地解释，不因旧地址或相似布局推断更早生命周期相同。

新增八字节分配一次，无新增 free、GC/flush、SVC、JNI 效果或 provider；
malloc/free/gc/flush 为 625/278/3/4。1151 停于下一 callback 之前，cursor
`+0x10aa00`、descriptor `0x7004c9f0`、wrapper/target
`+0x288898 -> +0x2850a8`（TLS 整数读取入口）。该 VM call、wrapper、target
均未执行，当前 TLS 对象来源、读取值及后续字符串填充仍待核对。

18 项双基址 native/model 对照覆盖正常／分配失败、跨页对象／payload、对象与 packed
别名、payload 与对象／packed 别名及不同 ELF 初始描述符。八项拒绝／页面回滚和
一个合成正例／18 类观察器损坏拒绝通过；组件分配器均为声明的合成服务，原生主路径
仍执行匹配的 Bionic malloc。新增状态经 76 个祖先类检查无重名，既有模型与冻结证据
未改写，前序组件仅以内容摘要引用，不计为本轮新增执行。

结论限于声明受控样本；原始 JNI 获取函数体仍由受控八字节 env 写入服务替代。真实
ART/JVM/Android、完整物理 ABI、并发语义、完整独立 signer 和线上接受均未验证。
公开输出不含输入、字段名、分配内容、源值或其摘要，也不含 GP/FP 寄存器转储。
见 [CRC 后默认字符串构造证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_crc_constructors_dynamic_20261124.json)。

规范 `--capture --compare-case`、默认离线校验和最终完整性检查通过；公开 case 与
独立原生探针逐字段相等，完整 CRC／第八 case 保持，18 项新增组件和八项拒绝结果
与独立报告一致。22 项损坏证据拒绝、四种错误 CLI、冻结覆盖拒绝和拒绝前后 hash
保持检查通过；公开观察器一个合成正例及 18 类损坏拒绝通过。1540 个 tracked 基线
文件中 1538 个字节保持，基线内仅追加日志和新文件属性规则。76 个祖先类状态名与
新增源码语法检查通过。本轮未额外执行完整 `--replay` CLI、Rust 测试或扫描器单测；
已知临时 Git 创建权限限制下的扫描器单测未重试、不记为通过。


### 2026-11-24：CRC 后默认字符串与暖 TLS 数值读取的连续关系

**Sample verified**：从默认字符串构造后的原停止入口继续，执行原始
`+0x288898 -> +0x2850a8` TLS u32 getter 及 `+0x34377c` emutls body；
2081 个新观察点之后，完整默认构造 case 逐字段保持。新窗口只允许这一次 VM
callback，下一 callback 在 VM call 前停止；TLS 源值及其摘要均不公开。

入口 cursor `+0x10aa00`、descriptor `0x7004c9f0`。原始 getter 使用
`+0x382920` 四字节 TLS 控制块，暖 index=5；实际数组 `0x136d6080` 的
`+48` 槽位指向 `0x136d94a8`，与前序 configuration TLS payload 相同。
执行原始 `pthread_getspecific` PLT 和匹配 libc `+0x68760` 函数体，核对实际返回
数组及非空槽位，未走新的 TLS 分配路径。正式采集进一步核对原始 19 字节分配的
事件起点及后续完整分配账本，确认未释放或同址重新分配；14 槽数组的 128 字节也
属于当前存活分配。未据源指针或布局推断业务字段含义。

观察点 62 在原始 `+0x2888a8` 将返回 W0 写入 packed `+16`，宽度恰为四字节；
其他 44 字节保持。65 返回 VM，实际 X0 等于 TLS u32，SP 与 X19-X29 恢复。
1738 在原始 `+0x16f8a0` 发生后续四字节结果读取，读值与 TLS 源相等。
`VM_result_reads.VM_cursor_offset` 来自既有 outer `PC_slot`（`+0xfe2d0`），
与 callback 使用的内层 cursor 分别解释，不把两个 PC 来源混为同一 VM 游标。

CRC 对象／payload／查找表、八个 JSON 节点及 owned key、默认构造后的空字符串
对象和 payload、TLS 控制块／线程数组／原始分配均在新窗口写保护并在停止时字节
保持。完成读取后的 descriptor 也保持；无新增 alloc/free、GC/flush、SVC、JNI
效果或 provider，malloc/free/gc/flush 仍为 625/278/3/4。

2081 停于下一 callback 之前，cursor `+0x10aa68`、descriptor `0x7004c9b0`、
wrapper/target `+0x2888b4 -> +0x248908`。该 VM call、wrapper 和 target 均未执行。
既有五参数格式化组件已覆盖这一地址对；当前调用的格式、参数来源及字符串结果
仍需后续连续核对，不以组件覆盖代替当前调用执行证据。

本轮重跑相关既有组件：14 项双基址冷／暖 TLS 原生/model 对照，覆盖零值、小数值、
有符号边界、全位值和暖数组空槽；15 项拒绝及页面回滚检查通过。新增读写观察器
一个合成正例／10 类损坏拒绝通过；其他前序组件仅引用冻结摘要，不计为新增执行。
新增状态经 77 个祖先类检查无重名；既有核心模型、祖先验证器和冻结证据未改写。

结论限于声明受控样本。原始 JNI 获取函数体仍由受控八字节 env 写入服务替代；
真实 ART/JVM/Android、完整物理 ABI、并发语义、完整独立 signer 和线上接受均未验证。
公开输出不含输入、字段名、分配内容、源值或其摘要，也不含 GP/FP 寄存器转储。
见 [CRC 后暖 TLS 读取证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_crc_tls_dynamic_20261124.json)。

规范 `--capture --compare-case`、默认离线校验和最终完整性检查通过；公开 case 与
独立原生探针逐字段相等，完整默认构造 case 保持，14 项相关既有 TLS 对照和 15 项
拒绝结果与独立报告一致。22 项损坏证据拒绝、四种错误 CLI、冻结覆盖拒绝和拒绝
前后 hash 保持检查通过；公开观察器一个合成正例及 10 类损坏拒绝通过。1542 个
tracked 基线文件中 1540 个字节保持，基线内仅追加日志和新文件属性规则。77 个
祖先类状态名与新增源码语法检查通过。本轮未额外执行完整 `--replay` CLI、Rust
测试或扫描器单测；已知临时 Git 创建权限限制下的扫描器单测未重试、不记为通过。


### 2026-11-25：TLS 异或结果进入五参数格式化及三轮原始 vsnprintf

**Sample verified**：从暖 TLS getter 后的原停止入口继续，执行原始
`+0x2888b4 -> +0x248908` 五参数 tail wrapper／字符串格式化函数；新增 13875 个
观察点，12999 返回 VM，完整前序暖 TLS case 在减去本次分配器增量后逐字段相等。
输出是前序默认构造的 `0x7004c470` StringObject，最终 length=51、capacity=64、
payload `0x136df440`，内容及 NUL 与从实际输入独立计算的格式化结果相等。

```mermaid
flowchart LR
  T[TLS u32] --> Z[零扩展至 VM 字]
  Z --> X[64 位 XOR]
  W[另一 VM 字，业务来源待定] --> X
  X --> A[第三个变参 X4]
  A --> F[原始格式化及三轮 vsnprintf]
  F --> S[51 字节 StringObject]
```

TLS 结果在父窗口尾段由 `+0x16f8a0` 四字节读取，`+0x16f8a4` 零扩展存入
`0x7004d378`。`+0x16a7dc` 读取该 VM 字；`+0x16a7e4` 从相邻
`0x7004d370` 读取另一 VM 字，原始 `+0x16a7fc` 执行 `EOR X11,X12,X11`。
异或结果在 `+0x16a810` 写回 `0x7004d370`，继而由 `+0x171240` 读取并在
`+0x171268` 写至 packed `+40`（`0x7004c9d8`）。这对应第三个变参 X4，
不是把 TLS 原值直接作为格式化参数。另一操作数的业务来源仍待追踪，不根据数值
相等推断其来自 CRC。这些额外来源观察属于已执行父窗口，不重复计为新增观察点。

最初限定同一 VM 寄存器直接复制的检查未通过；随后只允许复制的观察器正确拒绝
将 EOR 当作复制。最终观察器显式跟踪实际加载／存储／寄存器复制及无移位 64 位
XOR，独立计算并核对派生字在后续存储和读取中的值；不以数值碰巧相等恢复来源。
格式、输入值、输出内容及其摘要均不公开，也不将原生输出作为 VM 模型输入。

入口 cursor `+0x10aa68`、descriptor `0x7004c9b0`；覆盖完整 64 字节参数块，
核对实际 W2 零扩展和其后四个完整 X 参数，以及 target 的 X0／X1 和 tail LR。
三次实际进入匹配 libc `vsnprintf +0x647ec`，buffer size 依次为 47、52、103，
每次 va_list 初始 GP offset=-48、五个 GP 槽与参数块相等；返回长度、截断内容及
NUL 均核对。第二轮输出长度恰好等于 formatter 的 width，原始严格小于条件未满足，
因此仍扩大并执行第三轮。函数返回时 packed 全 64 字节、对象 vtable、相邻八字节
及 SP／X19-X29 保持；不将清理之后的 X0 解释为 StringObject 返回地址。

实际进入原始 malloc／free PLT 和匹配 Bionic 函数体；新增五次 alloc、五次 free，
分配尺寸为 16、8、64、128、64，一次 allocator GC、无新增 flush。最终输出地址
曾用于较早的临时 64 字节分配，账本明确先释放再重新分配，按新的存活分配解释。
malloc/free/gc/flush 为 630/283/4/4，显式服务计数保持，无新增 SVC、JNI 效果、
provider 或导入绑定。八个 JSON 节点及 key、CRC 存储、TLS 存储和只读格式输入
在新窗口写保护并在停止时字节保持；允许当前目标空字符串按已验证语义增长和填充。

13875 停于下一 callback 之前，cursor `+0x10aa98`、descriptor `0x7004c988`、
wrapper/target `+0x2888d0 -> +0x2613e4`；该 VM call、wrapper、target 均未执行。
本轮重跑相关既有五参数组件的 16 项双基址原生/model 对照及 16 项拒绝／页面回滚。
声明原生指令小程序核对一条跨槽位复制链及一次非零 XOR，四种同值来源失效、
六项保留写入拒绝、三个输入计算正例及四项不支持格式拒绝通过；其他冻结组件仅
引用摘要，不计为新增执行。新增状态经 78 个祖先类检查无重名。

结论限于声明受控样本。原始 JNI 获取函数体仍由受控八字节 env 写入服务替代；
真实 ART/JVM/Android、完整物理 ABI、并发语义、完整独立 signer 和线上接受均未验证。
公开输出不含输入、字段名、分配内容、格式内容、源值或其摘要，也不含 GP/FP 转储。
见 [TLS 异或与五参数格式化证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_crc_format5_dynamic_20261125.json)。

规范 `--capture --compare-case`、默认离线校验和最终完整性检查通过；公开 case 与
独立原生探针逐字段相等，完整暖 TLS case 保持，相关 16 项既有组件和 16 项拒绝
结果与独立报告一致。24 项损坏证据、四种错误 CLI、冻结覆盖拒绝及拒绝前后 hash
保持检查通过；公开版复制／XOR 原生指令正例、四种同值来源失效、六项保留写入
拒绝及输入计算三正例／四拒绝通过，另核对零扩展字的高四字节零值不恢复 TLS
来源。1544 个 tracked 基线文件中 1542 个字节保持，基线内仅追加日志和新属性规则。
78 个祖先类状态名与新增源码语法检查通过。本轮未额外执行完整 `--replay` CLI、
Rust 测试或扫描器单测；已知临时 Git 创建权限限制下的扫描器单测未重试、不记为通过。

### 2026-11-29 第三十七条回放为何停下

证据等级为 `Sample verified`。第 36、37 条报告及第 37 条运行日志的 SHA-256 均与[归档摘要](../platforms/bytedance/tomato/evidence/callback37_empty_heap_string_scope_leave_checkpoint_20261128.json)一致。第 37 条报告记录回调已返回，停止原因为 `next_VM_callback_before_execution`，下一次调用的三个进入标志均为假。运行日志共 116 行，没有 Python traceback。观察器在返回后的下一处调用主动停止模拟器。以上证据只覆盖第 38 条进入前。

在两份原始报告的内存副本中，分别在前序或后继报告的待执行回调中加入 `returned=true` 或 `wrapper_returned_to_VM=true`，其余字段保持不变。旧校验器接受四份矛盾副本。修复后，待执行回调的返回标志允许省略；若报告包含该标志，它必须为布尔值假。四份副本现均被拒绝，原始报告对仍通过。[校验器](../platforms/bytedance/tomato/python/check_recorded_callback_boundary.py)

### 2026-11-29 第三十八条停点的入口记录能区分哪些历史调用

证据等级为 `Sample verified`。第 37 条返回时，第 38 条的包装器及目标函数与已完成的第 17、23、27、31、36 条相同。逐字段比较停点记录，排除游标及三个执行标志后，第 27、36 条的对应字段均与第 38 条相同。入口记录能确认代码复用，无法单凭这些字段确定对象身份或第 38 条的返回结果。[冻结报告的摘要与哈希](../platforms/bytedance/tomato/evidence/callback37_empty_heap_string_scope_leave_checkpoint_20261128.json)

用第 35、36、37 条的保存报告作对照。在内存中复制第 36 条报告，分别用其中第 17、23、27、31 条的完整账本行替换末行，仅把游标改为原末行的值。以第 35 条报告为前序，旧校验器接受全部四份替换。更新后，校验器核对前序停点已记录的十个参数状态标志，能识别第 17、23、31 条替换中的分配或别名矛盾。第 27 条替换仍通过这一对报告的检查。再将各替换报告作为前序，与摘要哈希匹配的原始第 37 条报告比较，四份替换均因历史账本不同而被拒绝。原先通过的 30 对真实相邻报告仍全部通过。[离线校验器](../platforms/bytedance/tomato/python/check_recorded_callback_boundary.py)

### 2026-11-29 第三十八条入口前仍存活的堆字符串

证据等级为 `Sample verified`。第 27、36 条的入口标记相同，但两份对象的生命期可以区分。第 27 条返回后，它的唯一引用降到零；第 28 条释放四字节引用计数，第 29 条依次释放载荷和对象，并从存活分配账本移除两者。第 36 条记录的空字符串具有独立可核对的存活分配来源，引用计数从 2 降到 1，第 37 条返回后对象、载荷及引用计数仍存活。

对第 26 至 37 条的 12 份原始报告逐一核对，11 对相邻报告的前序文件 SHA-256 与回调账本均匹配，每条执行记录也与第 37 条报告保留的同名记录一致。从第 26 条返回到第 37 条返回，所有边界的累计 `malloc` 都是 653；累计 `free` 从 326 增至 332。逐条事件与计数差分相等，其余三次释放分别是第 33、34、35 条的栈字符串载荷。因此，在这个分配器覆盖的窗口内，第 27 条对象释放后没有经由 `malloc` 重新分配。若问第 38 条可能使用哪个**存活对象**，可排除第 27 条原对象；第 36 条对象当时仍存活，但入口标记没有给出第 38 条实际引用的对象身份。[第 37 条报告的归档哈希](../platforms/bytedance/tomato/evidence/callback37_empty_heap_string_scope_leave_checkpoint_20261128.json)

可在原始报告目录用 PowerShell 7 复算每一行的累计值和释放角色。下例按第 37 条冻结报告中保存的字段顺序读取第 26 至 37 条。

```powershell
$report = Get-Content advance_thirtyseventh_heap_string_scope_leave_callback_20261128.json -Raw | ConvertFrom-Json -AsHashtable
$rows = $report.post_constructor_window.thirtyseven_callback_execution
$names = 'twentysixth','twentyseventh','twentyeighth','twentyninth','thirtieth','thirtyfirst','thirtysecond','thirtythird','thirtyfourth','thirtyfifth','thirtysixth','thirtyseventh'
foreach ($name in $names) {
    $row = $rows[$name + '_callback']
    $counts = $row.raw_runner_allocator_counts_at_stop
    $roles = @($row.allocator_events | Where-Object operation -eq 'free' | ForEach-Object { $_.role })
    [pscustomobject]@{ Callback = $name; Malloc = $counts.malloc; Free = $counts.free; Released = $roles -join ', ' }
}
```

### 2026-11-29 第三十八条入口的地址匹配与分配标记

证据等级为 `Sample verified`。在第 37 条冻结报告中，取与待执行的第 38 条具有相同包装器和目标的记录。第 17、23、27、31、36 条以及第 38 条停点的 `arg1_matches_constructed_object` 均为真。生成该字段的表达式是 `arg1 == self._ctor_object`，只比较地址。第 36 条的专用观察器独立确认这个地址位于回放栈帧的作用域存储区。因此，在本次回放中可以确定第 38 条的第一参数沿用了同一栈地址。此字段不读取其中的内容，也不比较第二参数所指的堆对象。[第 37 条冻结报告摘要](../platforms/bytedance/tomato/evidence/callback37_empty_heap_string_scope_leave_checkpoint_20261128.json)

第 36、38 条的 `arg2_is_tracked_allocation` 都为假。生成器只在一段分配事件中按分配起始地址查找：该窗口开始前已分配的对象可能仍然存活，指向块内部的地址也不会命中。第 36 条就是已验证的实例：专用观察器在完整分配记录中确认第二参数指向存活的 24 字节对象。第 38 条的这个标志无法确定第二参数指向哪个对象或该对象是否存活。

在私有采集目录中，可用 `rg -n 'arg1_matches_constructed_object=|arg2_is_tracked_allocation=' advance_after_constructor_callback_20261125.py` 查看两个判断，用 `rg -A 5 'def _jff_live' probe_vm9_json_field_flow_20261124.py` 查看事件窗口。两份源码的 SHA-256 分别为 `2a207d08b521039ab97a64e45f17858a16614b5718c8c9d11bb5918a59c4bf4f` 和 `3f317c3b85d63c985c7be6fbad5072191f23e2135efb42538975d8644c70bb15`。只取这两个字段表达式与建表函数，用合成地址复算：窗口前分配、块内部地址和已释放地址均得到追踪值假；窗口内仍存活的分配起始地址得到真；仅更换第一参数地址会改变对象地址匹配值，第二参数追踪值保持。第 38 条的执行标志仍为假。

### 2026-11-28 第三十七条空堆字符串作用域退出

证据等级为 `Sample verified`。离线连续回放中，第 37 条回调调用了一次原始 libc 解锁函数，返回值为 0。此前由回放线程持有的递归锁已完全释放。空堆字符串及其载荷继续存活，入口和下一停点的引用计数均为 1。含返回后调度在内，共记录 788 个指令观察点和 64 次写入，分配器事件与显式服务调用的增量均为零。

通用校验器输出 `returned=37 next_unentered=38`，下一游标为 `0x10b69c`。专用校验器确认前 36 条记录与上一份报告相同，完整前序投影一致，并拒绝了 23 份损坏报告。另有 70 个合成读写场景用于检验观察器。[证据摘要](../platforms/bytedance/tomato/evidence/callback37_empty_heap_string_scope_leave_checkpoint_20261128.json)

### 2026-12-04 第三十八条堆字符串作用域调用

证据等级为 `Sample verified`。从第三十七条冻结停点连续重放，第三十八条原始 wrapper/target 均进入并返回，随后在第三十九条 VM 调用前停止。第三十八条返回值 `X0=0`，寄存器和栈恢复；作用域对象的 word 被替换。第二参数是入口已存活的堆字符串，容量 11、长度 10；其对象头、载荷、NUL、引用计数和完整分配账本保持不变。窗口没有新增 malloc/free 或显式服务调用，原始 libc 加锁路径进入一次，mutex 从未持有变为当前线程持有。

通用父级 finalizer 在把第三十八条接回旧的第三十七条投影时拒绝了后处理状态，因此本摘要不宣称完整父级投影相等；独立校验器逐项核对第三十八条返回、对象生命周期、锁状态和第三十九条未进入。观察到 111 个指令点、31 个原生写入；下一游标为 `0x10b72c`，下一 wrapper/target 为 `0x288540 -> 0x26c9d0`。[脱敏证据摘要](../platforms/bytedance/tomato/evidence/callback38_scope_string_lock_checkpoint_20261204.json)

### 2026-12-04 第三十九条入口的作用域与参数边界

证据等级为 `Sample verified`。从第三十八条返回后的停点继续重放，在第三十九条 wrapper/target (`0x288540 -> 0x26c9d0`) 进入前停止。作用域地址可映射且 vtable 匹配，scope word 仍等于第三十八条使用的堆字符串地址；第三十九条第二参数可映射，但不是当前分配账本中的精确起始地址，也不落入任何已记录的 live allocation。增强入口检查确认它是主镜像中的可执行地址，并匹配第三十八条的 target `0x26c858`，因此它不是字符串对象。第三十九条未执行，分配账本保持 322 个对象、985 个事件。[脱敏证据摘要](../platforms/bytedance/tomato/evidence/callback39_entry_scope_word_checkpoint_20261204.json)

### 2026-12-04 第三十九条诊断作用域解锁

证据等级为 `Sample verified`。从第三十八条返回状态执行第三十九条 `0x288540 -> 0x26c9d0`，原始 wrapper/target 各进入一次并返回 `X0=0`。第三十九条第二参数是第三十八条 target 的代码指针；它没有作为字符串对象被解引用。作用域内容保持不变，原始 libc 解锁路径进入一次，mutex 状态发生预期变化；没有新增或释放分配。随后在第四十条入口前停止，下一游标为 `0x10b74c`，wrapper/target 为 `0x2884cc -> 0x2484b8`。父级 finalizer 的完整投影仍未闭合，摘要只记录独立直接观察结果。[脱敏证据摘要](../platforms/bytedance/tomato/evidence/callback39_diagnostic_scope_unlock_checkpoint_20261204.json)

### 2026-12-04 第四十条栈空字符串析构停点

证据等级为 `Sample verified`。在同一受控离线回放中执行第四十条 `0x2884cc -> 0x2484b8`。入口第一参数是栈上的空 StringObject，length 为 0、payload capacity 为 1；第二参数位于映射代码区，不作为字符串对象解引用。wrapper 和 target 各进入一次并返回，SP 与 X19–X29 恢复。原始 Bionic free 释放该 1 字节 payload，字符串对象本身保留在栈上，析构后头部恢复为空对象状态。分配账本由 322 个 live allocation、985 个事件变为 321 个、986 个事件，唯一新增事件是该 payload 的 free；未进入 deleting destructor 或 operator delete。回放随后停在第四十一条进入前，下一游标为 `0x10b770`，下一 wrapper/target 为 `0x288530 -> 0x26c858`。继承父级 finalizer 的完整投影仍未闭合，摘要只记录第四十条直接观察与下一边界不变量。[脱敏证据摘要](../platforms/bytedance/tomato/evidence/callback40_stack_empty_string_destructor_checkpoint_20261204.json)

### 2026-12-04 第四十一条栈对象诊断 scope entry 停点

证据等级为 `Sample verified`。在同一受控离线回放中执行第四十一条 `0x288530 -> 0x26c858`。入口第一参数是此前构造并复用的栈对象，第二参数为 `NULL`；wrapper 和 target 各进入一次并返回，实际返回寄存器 `X0=0`，SP 与 X19–X29 恢复。原始 libc `pthread_mutex_lock` 路径进入一次，scope 对象按原始四段写入 vtable、状态和 word，word 在回调内部的 `0x26c8a4` 清零，返回时已经为空；对应 mutex 状态发生一次预期变化。没有新增 allocator 事件，live allocation 保持 321 个。回放随后停在第四十二条进入前，下一游标为 `0x10b7fc`，下一 wrapper/target 为 `0x288540 -> 0x26c9d0`。继承父级 finalizer 的完整投影仍未闭合，摘要只记录第四十一条直接观察与下一边界不变量。[脱敏证据摘要](../platforms/bytedance/tomato/evidence/callback41_stack_scope_entry_checkpoint_20261204.json)

### 2026-12-04 第四十二条栈 scope leave 停点

证据等级为 `Sample verified`。在同一受控离线回放中执行第四十二条 `0x288540 -> 0x26c9d0`。入口第一参数是第四十一条建立的栈 scope，第二参数匹配 scope target 代码指针；wrapper 和 target 各进入一次并返回，实际返回 `X0=0`，SP 与 X19–X29 恢复。scope word 保持为空，原始 libc `pthread_mutex_unlock` 路径进入一次，选定 mutex 从当前线程持有态转为空闲态。没有新增 allocator 事件，live allocation 保持 321 个。回放随后停在第四十三条进入前，下一游标为 `0x10b824`，下一 wrapper/target 为 `0x288530 -> 0x26c858`。继承父级 finalizer 的完整投影仍未闭合，摘要只记录第四十二条直接观察与下一边界不变量。[脱敏证据摘要](../platforms/bytedance/tomato/evidence/callback42_stack_scope_leave_checkpoint_20261204.json)

### 2026-12-04 第四十三、四十四条返回与回放报告保留修复

证据等级为 `Sample verified`。第四十三条 `0x288530 -> 0x26c858` 以存活的 24 字节堆 StringObject 为 word 建立栈 scope，原始 libc 加锁入口执行一次，对象头保持。第四十四条 `0x288540 -> 0x26c9d0` 使用同一 scope 解锁，原始 libc 解锁入口执行一次，实际返回 `X0=0`，SP 与 X19–X29 恢复。解锁后的完整 48 字节 mutex 与入口状态、原线程归属独立计算的结果相等；堆字符串对象头、载荷及其他所有存活分配字节保持。第四十四条没有新增 allocator 事件，live allocation 保持 321 个，随后停在第四十五条入口前：游标 `0x10b8c0`，wrapper/target 为 `0x288530 -> 0x26c858`。[第四十三条摘要](../platforms/bytedance/tomato/evidence/callback43_live_heap_string_scope_checkpoint_20261204.json)、[第四十四条摘要](../platforms/bytedance/tomato/evidence/callback44_live_heap_string_scope_leave_checkpoint_20261204.json)

本轮修复两处观察器问题：第三十八条以后的直接观察器不再更新祖先指令列表，旧计数因此错误地报告为 0；现按各条实际轨迹计数。旧的后续回放还会覆盖父报告并留下空的下一边界；现每次运行使用独立目录，在每条返回后的调度边界保存完整报告。本轮保留第三十八至第四十四条共七份带下一边界的报告，六份既有本地报告的 SHA-256 在运行前后相等。第四十至第四十四条各自的返回及相邻边界均通过实际 CLI 校验，旧的缺失边界报告和旧格式报告被拒绝。原始记录、修正前脚本及本次脚本均保留在本地。

第三十八至第四十二条摘要已用这次独立目录的采集重新核对来源，并将错误命名的“含调度段指令数”改为 `wrapper_entry_through_VM_resume` 范围。第四十四条该范围为 54 个指令点、8 次写入；返回后的调度段另有 679 个指令点。第四十一条 word 清零时点也已校正为回调内部。父级完整投影仍未通过：已记录的异常位置是旧第三十七条 `finish` 的第 253 行，延长回放后未恢复其 `stop_reason` 条件；本轮没有以直接观察校验替代该父级校验。

[离线校验器](../platforms/bytedance/tomato/python/check_callback_observation.py) 可运行 `python check_callback_observation.py REPORT.json --returned 44 --parent CALLBACK43.json`，检查轨迹计数、入口次数、返回状态、写入计数、分配账本和相邻边界的一致性。此检查读取已保存的报告，不能证明完整父级投影或线上接受。8 项新增回归覆盖零计数、缺失边界、重复入口、错误返回、寄存器恢复、分配账本矛盾和实际 CLI 正反例。

### 2026-12-04 第四十五条空堆字符串 scope 入口返回

证据等级为 `Sample verified`。从第四十四条保存的下一边界连续重放，执行第四十五条 `0x288530 -> 0x26c858`，随后停在第四十六条入口前。第一参数复用既有栈 scope，第二参数是另一个存活的 24 字节空 StringObject，length 为 0、payload capacity 为 1。原始 wrapper、target 和匹配 libc 加锁入口各进入一次；四次 scope 写入及 mutex 状态写入顺序均按原始指令位置核对。完整 mutex 返回状态与入口状态、线程归属独立计算的结果一致，实际 `X0=0`，SP 与 X19–X29 恢复。字符串对象头、载荷及其余所有存活分配在回调返回时逐字节保持，allocator 事件无新增，live allocation 保持 321 个。[脱敏证据摘要](../platforms/bytedance/tomato/evidence/callback45_empty_heap_string_scope_checkpoint_20261204.json)

本次回调入口至 VM 返回共 111 个指令点、31 次写入；返回后到下一边界的调度段另有 974 个指令点、69 次写入。下一游标为 `0x10b938`，第四十六条 wrapper/target 为 `0x288540 -> 0x26c9d0`，均尚未进入。栈范围扫描没有找到该对象与存活四字节计数器的配对，因此本摘要不宣称已验证引用计数。继承父级完整投影仍停在旧第三十七条后处理器的 `stop_reason` 断言，直接观察结果不替代完整投影校验。

此次使用独立输出目录，既有六份早期报告及第四十四条冻结报告的 SHA-256 在运行前后保持。实际离线校验器以 `--returned 45 --parent CALLBACK44.json` 通过，并拒绝四份分别损坏指令计数、下一边界、未进入标记和 allocator 事件总数的报告。原始记录、失败位置及来源哈希清单保留在本地；公开仓库只归档脱敏摘要。

### 2026-12-04 回调报告的调度段校验修复

证据等级为 `Sample verified`。在第四十五条报告的内存副本中，将返回后调度段指令计数由 974 改为 0，保留完整轨迹，旧校验器仍返回通过；冻结报告未改写。现对包含 `dispatch_after_return` 的报告检查非空轨迹、准确计数、写入位置与阶段，并拒绝轨迹已执行下一 VM call、wrapper 或 target 的矛盾记录。没有该字段的旧版报告继续按原有证据范围检查。[校验器](../platforms/bytedance/tomato/python/check_callback_observation.py)

新增五项回归覆盖有效调度记录、损坏计数或轨迹、下一回调已经进入、写入与调度不符及实际 CLI 拒绝路径。修复前测试复现拒绝缺失，修复后 13 项回调观察器测试全部通过；第四十五条原始报告及其第四十四条相邻报告通过实际 CLI 校验。此修复检查已记录数据的内部一致性，完整父级投影仍未验证。

### 2026-12-05 第四十六条空堆字符串 scope leave 返回

证据等级为 `Sample verified`。单进程从前序路径连续重放，执行第四十六条 `0x288540 -> 0x26c9d0`，返回 VM 后停在第四十七条入口前。入口与第四十五条冻结报告的下一边界完全相同，复用同一栈 scope、存活空堆 StringObject 与 mutex；对象 length 为 0、payload capacity 为 1。原始 wrapper、target 和匹配 libc 解锁入口各执行一次，实际 `X0=0`，SP 与 X19–X29 恢复。[脱敏证据摘要](../platforms/bytedance/tomato/evidence/callback46_empty_heap_string_scope_leave_checkpoint_20261205.json)

mutex 由原线程持有的 `0x4001` 变为 `0x4000`，owner 清零；完整 48 字节与独立计算一致。实际先在 `libc:0x68e48` 清零 owner，再在 `libc:0x68e54` 更新状态半字；scope 仅在 `main:0x26c9dc` 写入原 vtable。字符串头、载荷及其余所有存活分配在回调返回时逐字节保持。allocator 事件总数保持 986，live allocation 保持 321，无新增分配或释放。回调入口至 VM 返回有 54 个指令点、8 次写入；返回后调度段另计 733 个指令点、56 次写入。下一游标为 `0x10b960`，第四十七条 wrapper/target 为 `0x288530 -> 0x26c858`，VM call、wrapper 与 target 均未执行。

实际离线 CLI 以 `--returned 46 --parent CALLBACK45.json` 通过。独立复核核对了相邻 scope/字符串/mutex 身份、完整解锁字节、写入位置与顺序、分配及调度账本；五份损坏报告分别改动回调计数、下一边界、进入标记、分配事件总数与调度计数，均被拒绝，另有“mutex 仍持锁”的语义反例被拒绝。独立输出目录中的第四十五条报告与冻结原件哈希一致，六份早期报告及第四十四、四十五条冻结报告共八份既有文件保持。

结论限于离线受控样本。旧第三十七条终结器的 `stop_reason` 断言仍失败并保存了具体位置，完整父级投影未通过；引用计数、完整独立 signer、线上接受和主机并发未验证。原始运行报告、损坏副本、复核器与 SHA-256 清单保留本地，公开仓库仅保存脱敏摘要与研究日志。

### 2026-12-05 第四十七条四字节堆字符串 scope 入口返回

证据等级为 `Sample verified`。单进程从前序路径连续执行第四十七条 `0x288530 -> 0x26c858`，随后停在第四十八条入口前。入口与第四十六条冻结报告的下一边界完全一致。参数为另一份存活的 24 字节 StringObject，vtable 与原库相符，length 为 4、payload capacity 为 5，末尾 NUL 与存活载荷分配均已核对。此对象不沿用前一份空字符串的内容假设，也不因早期记录出现相同地址而宣称生命周期相同。[脱敏证据摘要](../platforms/bytedance/tomato/evidence/callback47_live_heap_string_scope_checkpoint_20261205.json)

原始 wrapper、target 和匹配 libc 加锁入口各执行一次，四次 scope 写入顺序及原指令位置一致。原 mutex 从 `0x4000` 变为 `0x4001`，owner 为原线程，完整 48 字节与独立计算一致。实际 `X0=0`，SP 与 X19–X29 恢复。字符串头、五字节载荷及其他全部存活分配在回调返回时逐字节保持；分配事件总数保持 986，live allocation 保持 321，无新增分配或释放。回调入口至 VM 返回有 111 个指令点、31 次写入；返回后调度段另计 1570 个指令点、122 次写入。下一游标为 `0x10ba08`，第四十八条 wrapper/target 为 `0x288540 -> 0x26c9d0`，VM call、wrapper 和 target 均未执行。

实际离线 CLI 以 `--returned 47 --parent CALLBACK46.json` 通过。独立复核检查了相邻边界、参数来源、字符串布局、mutex 完整结果、实际写入与账本；五份损坏报告及“mutex 未加锁”的语义反例均被拒绝。复核器此前还使用第四十五条真实锁报告交叉验证，并拒绝错误 scope 对象与 mutex 写入位置。输出目录内第四十六条报告与冻结原件哈希一致，六份早期报告和第四十四至四十六条冻结报告共九份既有文件保持，23 份文件的最终完整性清单通过。

栈扫描未找到本对象与存活四字节计数器的配对，引用计数未验证。旧第三十七条终结器的 `stop_reason` 断言仍失败并单独保存，完整父级投影、完整独立 signer、线上接受和主机并发均未验证。原始采集、执行器、复核器及损坏副本保留本地，公开摘要不包含字符串内容或其摘要。

同期排查 Pages 发布失败：上传的 `github-pages` 产物存在且未过期，但部署动作报未找到。提交 `2acd329` 仅将 `actions/deploy-pages` 从 v4 更新至原生 Node 24 的 v5，保留上传步骤；该提交的真实 `pages` 与 `verify` 工作流均通过。后续 `49c4346` 的 `verify` 通过，Pages 又出现相同的产物查找失败，因此前次成功不足以证明升级解决了根因。进一步单独将 `actions/upload-pages-artifact` 从 v3 更新为官方当前 v5，使用其内置的 `upload-artifact` v7；发布结果须由更新后的真实工作流核验，不将版本变更本身计为成功。

### 2026-12-05 相邻回调报告的父文件哈希校验

证据等级为 `Sample verified`。第四十七条报告已经记录父文件 SHA-256，但旧离线 CLI 只比较相邻回调编号和边界；将第四十六条父报告副本的 `X0` 改为 123、保持边界不变后，旧 CLI 仍接受。冻结报告未改写。现有 `--parent` 文件按同一份字节解析并计算 SHA-256，报告中的 `parent_report_sha256` 必须是有效摘要并与文件相等，格式错误、内容变化或仅字节编码变化均拒绝。[校验器](../platforms/bytedance/tomato/python/check_callback_observation.py)

输出 `parent_file_digest_verified` 单独表示父文件匹配；没有摘要的旧报告仍只检查其原有范围，标记为 false。此结果不证明完整父级投影，也不验证报告由谁产生。共享严格 JSON 解析规则保留不变，使用已有解码逻辑解析已捕获字节。新增实际 CLI 回归覆盖匹配父文件、修改返回值、改变文件字节、非法或空摘要及无摘要旧报告；相关 72 项校验回归和 757 份源码检查通过。第四十七条真实报告与原父文件通过，替换父文件的副本被拒绝。

### 2026-12-05 第四十八条四字节堆字符串 scope leave 返回

证据等级为 `Sample verified`。单进程连续重放第四十八条 `0x288540 -> 0x26c9d0`，返回 VM 后停在第四十九条入口前。入口与第四十七条冻结报告的下一边界完全相同，复用同一栈 scope、24 字节 StringObject 和 mutex；字符串 length 为 4、payload capacity 为 5，末尾 NUL 及前次对象头、载荷逐字节相同。原 wrapper、target 和匹配 libc 解锁入口各执行一次，实际 `X0=0`，SP 与 X19–X29 恢复。[脱敏证据摘要](../platforms/bytedance/tomato/evidence/callback48_live_heap_string_scope_leave_checkpoint_20261205.json)

mutex 状态从 `0x4001` 变为 `0x4000`，owner 清零；完整 48 字节与独立计算一致。实际先在 `libc:0x68e48` 清零 owner，再于 `libc:0x68e54` 更新状态半字；scope 仅在 `main:0x26c9dc` 写入原 vtable。字符串头、五字节载荷及其余所有存活分配在回调返回时逐字节保持。分配事件总数保持 986，live allocation 保持 321，无新增分配或释放。回调入口至 VM 返回有 54 个指令点、8 次写入；返回后调度段另计 579 个指令点、46 次写入。下一游标为 `0x10ba28`，第四十九条 wrapper/target 为 `0x2884cc -> 0x2484b8`，均未执行。

实际离线 CLI 以 `--returned 48 --parent CALLBACK47.json` 通过，并明确输出 `parent_file_digest_verified=true`。独立复核核对了相邻 scope/字符串/mutex 身份、完整解锁字节、实际写入顺序和分配账本。五份损坏报告分别改动指令计数、下一边界、进入标记、分配事件总数与调度计数，另有“mutex 仍持锁”和“替换父文件”两个反例，均被拒绝。复核器此前用第四十六条真实解锁报告交叉验证，还拒绝错误 scope 对象、mutex 写入位置及被改字符串载荷。输出目录中的第四十七条报告与冻结原件哈希一致，六份早期报告和第四十四至四十七条冻结报告共十份既有文件保持，28 份文件最终完整性清单通过。

结论限于离线受控样本。旧第三十七条终结器的 `stop_reason` 断言仍失败并单独保存，完整父级投影未通过；引用计数、完整独立 signer、线上接受和主机并发未验证。原始记录、执行器、复核器和损坏副本保留本地，公开摘要不包含字符串内容或其摘要。

### 2026-12-05 回调写入阶段标记校验

证据等级为 `Sample verified`。将第四十八条报告副本中一条回调写入的 `phase` 改成 `dispatch`，保留写入位置和轨迹，旧 CLI 仍接受。现对带阶段字段的回调写入要求其值为 `callback`，拒绝调度阶段或无效值；没有该字段的旧报告保留原检查范围。冻结报告未改写。[校验器](../platforms/bytedance/tomato/python/check_callback_observation.py)

新增回归先复现四种错误标记未被拒绝，再验证修复结果。相关 73 项校验回归和 757 份源码检查通过；第四十八条真实报告及父文件通过实际 CLI，阶段错误副本被拒绝。检查只证明报告内部的一致性，完整父级投影仍未验证。

### 2026-12-05 第四十九条栈字符串析构返回

证据等级为 `Sample verified`。单进程从前序路径连续执行第四十九条 `0x2884cc -> 0x2484b8`，随后停在第五十条入口前。入口与第四十八条冻结报告的下一边界完全相同。参数是栈上的 24 字节 StringObject，length 为 4、payload capacity 为 8；对象和载荷均与第四十七、四十八条所用堆字符串不同。载荷的当前存活分配来源、释放前完整内容和 NUL 已核对。[脱敏证据摘要](../platforms/bytedance/tomato/evidence/callback49_stack_string_destructor_checkpoint_20261205.json)

原始 wrapper、target、free PLT 和匹配 libc free 各进入一次。对象依次在 `main:0x2484d4` 写回原 vtable、`main:0x2484e0` 清空载荷指针、`main:0x2484ec` 写入原库重置常量；返回时 capacity 为 0、length 为哨兵值 -221、payload 为 NULL。栈对象未释放，载荷恰有一次 free，原生分配器内观察到一次 `libc:0x97f40` flush。SP 与 X19–X29 恢复，描述符、对象邻接字节及其他所有存活分配在返回时逐字节保持。目标返回 void，未将 X0 解释为结果或成功码。

分配事件从 986 增至 987，live allocation 从 321 减至 320；无新增分配。回调入口至 VM 返回有 822 个指令点、113 次写入，返回后调度段另计 479 个指令点、41 次写入。下一游标为 `0x10ba44`，第五十条 wrapper/target 为 `0x28863c -> 0x26cc8c`，VM call、wrapper 与 target 均未执行。

实际离线 CLI 以 `--returned 49 --parent CALLBACK48.json` 通过，父文件哈希匹配。独立复核核对了保存操作数、对象布局、原库重置常量、实际写入顺序、free 入口及分配账本。六份基础损坏报告、三份分别破坏载荷退休标记、对象头重置、头部写入位置的语义反例，以及替换父文件反例均被拒绝。输出目录中的第四十八条报告与冻结原件哈希一致，六份早期报告和第四十四至四十八条冻结报告共十一份既有文件保持，34 份文件最终完整性清单通过。

完整父级投影仍在旧第三十七条终结器的 `stop_reason` 断言处失败，具体位置单独保存。结论限于离线受控样本，引用计数、完整独立 signer、线上接受和主机并发未验证。原始采集、执行器、复核器及损坏副本保留本地，公开摘要不含字符串内容或其摘要。

### 2026-12-05 第五十条 warm 随机 getter 返回

证据等级为 `Sample verified`。单进程从前序路径连续执行第五十条 `0x28863c -> 0x26cc8c`，随后停在第五十一条入口前。入口与第四十九条冻结报告的下一边界完全相同。原生随机 guard 已 warm；原 wrapper、getter、rand PLT、匹配 libc rand、random 及状态递推函数各进入一次，没有进入重新播种、取时或 canary 失败分支。[脱敏证据摘要](../platforms/bytedance/tomato/evidence/callback50_warm_random_getter_checkpoint_20261205.json)

当前随机类型为 3，状态数组为 124 字节。入场时独立计算两单元的 32 位和、右移结果和两指针更新；完整状态数组、指针所在数据块及随机 mutex 的返回字节均与预期相同。实际在 `libc:0x487e0` 写入四字节状态，在 `libc:0x487f8`、`libc:0x48800` 分别写入两个八字节指针。wrapper 仅在 `main:0x28864c` 将返回 W0 写入描述符 `+8` 四字节结果槽，描述符其他字节及填充保持。通用边界解析器将旧结果槽列为 `arg1`，但它不是 getter 的对象参数，执行时未将该旧值作为对象指针使用。

原始 canary 保存、核对和 TLS 字节保持通过，随机 mutex 完整恢复，SP 与 X19–X29 恢复。所有存活分配在回调返回时逐字节保持；分配事件总数保持 987，live allocation 保持 320，无新增分配或释放。回调入口至 VM 返回有 127 个指令点、26 次写入，返回后调度段另计 1057 个指令点、77 次写入。下一游标为 `0x10ba7c`，第五十一条 wrapper/target 为 `0x288530 -> 0x26c858`，VM call、wrapper 与 target 均未执行。

实际离线 CLI 以 `--returned 50 --parent CALLBACK49.json` 通过，父文件哈希匹配。独立复核从入场随机状态重新计算结果与更新字节，并核对实际写入顺序、描述符结果与填充、原生入口轨迹及分配账本。六份基础损坏报告、三份分别损坏随机结果、描述符填充、随机状态写入的语义反例，以及替换父文件反例均被拒绝。另以合成输入对照既有随机模型，覆盖普通加法递推、前指针回绕、后指针回绕和线性分支，四组结果一致，四份状态字节损坏均被拒绝；合成检查与本次原生运行分别记录，未作为新增实际原生分支覆盖。

输出目录中的第四十九条报告与冻结原件哈希一致，六份早期报告和第四十四至四十九条冻结报告共十二份既有文件保持，38 份文件最终完整性清单通过。旧第三十七条终结器的 `stop_reason` 断言仍失败并单独保存，完整父级投影未通过。结论限于离线受控样本，完整独立 signer、线上接受和主机并发未验证。原始执行器、报告、复核器和损坏副本保留本地，公开摘要不含随机结果、随机状态字节或其摘要。

### 2026-12-05 第五十一条八十八字节堆对象 scope 入口返回

证据等级为 `Sample verified`。单进程从前序路径连续执行第五十一条 `0x288530 -> 0x26c858`，随后停在第五十二条入口前。入口与第五十条冻结报告的下一边界完全相同。参数指向一块独立存活的 88 字节堆分配；入口探针记录的分配起点、大小、选中 mutex 和锁状态与正式入场记录一致。当前没有识别出既有 StringObject 布局，也没有命中所检查的已知对象指针关系，其业务类型仍未确认。[脱敏证据摘要](../platforms/bytedance/tomato/evidence/callback51_live_heap_object_scope_checkpoint_20261205.json)

原始 wrapper、target 和匹配 libc 加锁入口各进入一次，四次 scope 写入及两次 mutex 写入顺序均按原指令位置核对。mutex 状态从 `0x4000` 变为 `0x4001`，owner 为原线程；完整 48 字节与独立计算一致。实际 `X0=0`，SP 与 X19–X29 恢复。88 字节参数分配及其他存活分配在回调返回时逐字节保持，只有选中 mutex 按预期更新；分配事件总数保持 987，live allocation 保持 320，无新增分配或释放。

回调入口至 VM 返回有 111 个指令点、31 次写入，返回后调度段另计 1017 个指令点、75 次写入。下一游标为 `0x10bab4`，第五十二条 wrapper/target 为 `0x288540 -> 0x26c9d0`，VM call、wrapper 与 target 均未执行。实际离线 CLI 以 `--returned 51 --parent CALLBACK50.json` 通过，父文件哈希匹配。独立复核核对了保存操作数、对象入场探针、完整锁状态、实际写入顺序和分配账本；六份基础损坏报告、三份分别破坏加锁结果、scope 对象、mutex 写入位置的语义反例，以及替换父文件反例均被拒绝。

输出目录中的第五十条报告与冻结原件哈希一致，六份早期报告和第四十四至五十条冻结报告共十三份既有文件保持，41 份文件最终完整性清单通过。栈扫描未找到本对象与存活四字节计数器的配对，引用计数未验证。完整父级投影仍在旧第三十七条终结器的 `stop_reason` 断言处失败并单独保存。结论限于离线受控样本，完整独立 signer、线上接受和主机并发未验证。原始报告、执行器、复核器和损坏副本保留本地，公开摘要不包含对象内存内容。

### 2026-12-05 八十八字节 scope 对象的配置布局线索

证据等级为 `Static only`。第五十一条保存的 88 字节参数对象，其首指针与原库 `.data.rel.ro` 中 `+0x35ba78` 相等，与既有 `vm9_objects.construct_configuration_object_layout` 模型写入值一致。原始 `+0x26194c` 构造函数在 `+0x2619dc` 写入该 vtable，于 `+0x261a10` 调用内嵌 `+0x28` 字符串构造，于 `+0x261a18` 调用 `+0x48` 容器引用构造。已保存对象在 `+0x28` 的字符串 vtable 和长度/容量关系也匹配这一布局。[静态对照摘要](../platforms/bytedance/tomato/evidence/scope_object88_configuration_layout_static_20261205.json)

本次检查使用原库反汇编、现有布局代码和已冻结对象头的布局关系，不执行新构造函数。未建立该构造函数到当前 88 字节分配的动态来源链，业务类型及内部引用所有权仍未验证；该线索不提升第五十一条的业务类型声明。原始字段字节和反汇编保留本地，公开仅归档位置、匹配关系与来源哈希。

### 2026-11-28 第三十六条空堆字符串作用域入口

证据等级为 `Sample verified`。新增私有观察器从第三十五条的冻结停点连续执行第三十六条 `0x288530 -> 0x26c858`，返回 VM 后停在第三十七条入口前。下一游标为 `0x10b674`，下一包装器及目标为 `0x288540`、`0x26c9d0`。完整第三十五条报告投影逐字段相等，前 35 条账本记录保持。[证据摘要](../platforms/bytedance/tomato/evidence/callback36_empty_heap_string_scope_checkpoint_20261128.json)

入口检查确认参数为另一份存活的 24 字节堆字符串，length=0、capacity=8，具有存活的八字节载荷；栈上的引用对指向该对象及四字节引用计数。完整分配账本核对了对象、计数和载荷的当前分配来源。该对象早于后段 JSON 分配窗口，不能仅用后段账本判断其生命周期；其业务来源尚未确认。

本次选择已存在且未持有的递归锁，实际进入一次原始 libc 加锁函数和一次递归锁辅助函数。四次作用域写入、锁状态与 owner 写入均匹配原始指令及独立计算。返回后的 VM 指令只将本次引用计数从 2 降到 1，对象、载荷和计数分配继续存活。缓存标识字符串及其计数保持，三份已重置的默认栈字符串及其已释放载荷继续受保护；其他存活分配字节、描述符、作用域保留字段、SP 和被调用者保存寄存器通过检查。

新增窗口含 1194 个指令观察点和 110 次写入，包含返回后的调度段。malloc/free/gc/flush 计数保持为 653/332/4/10，无新增分配器事件或显式服务调用。完整前序投影与 25 种损坏报告拒绝检查通过，通用校验器输出 `returned=36 next_unentered=37`。57 项合成观察器检查覆盖原始指令位置、计数递减、保留字节、继承保护和三块已释放载荷的读写拒绝；既有 39 项生命周期检查及 25 项通用校验器回归通过。合成检查验证观察器，连续主路径提供原始 Bionic 执行证据。

原始观察器、报告和日志保留本地，摘要记录十份来源的 SHA-256，第三十五条已归档的七份来源摘要保持。706 份 Python 源码检查、6 项扫描器测试和 4 项 Rust 测试通过。结论限于离线受控样本；第三十七条未进入，完整独立 signer、线上接受和主机并发仍未验证。

### 2026-11-28 离线报告精确比较小数，拒绝舍入和下溢掩盖的差异

证据等级为 `Sample verified`。用旧提交的校验器运行新增命令行回归，复现了六组不同小数被误判为一致，包括 `1.00000000000000001` 与 `1.00000000000000002`、超过双精度精确整数范围的小数，以及 `1e-10000` 与 `2e-10000`。嵌套记录中的精度差异和两份输入中的超范围负指数也复现了错误通过。

读取时现在直接用 `Decimal` 保存小数的精确值，前序账本按 JSON 结构递归比较。整数、小数、布尔值和字符串保持类型区分，小数的正负零保持区分；对象字段顺序不影响比较，相等小数的不同写法（如 `1.2500` 与 `125e-2`）继续兼容。既有非标准数值和浮点溢出拒绝规则保留，超出 Decimal 指数范围的输入返回 `UNVERIFIED`，不输出成功结果或堆栈。

六项新增测试覆盖精度丢失、下溢、相等小数写法、嵌套类型、字段顺序和超范围指数；完整 25 项回归通过，测试沿用现有 CI 入口。已保存的第 34→35 条报告用修复版重新校验通过，输出 `returned=35 next_unentered=36`。本次修复提高离线报告比较的准确性，未执行新回调。

### 2026-11-28 离线报告读取拒绝非有限数值并处理嵌套超限

证据等级为 `Sample verified`。命令行回归复现默认 JSON 读取接受 `NaN`、`Infinity` 和 `-Infinity`，并把 `1e10000`、`2e10000` 均解析成无穷大；当后两个不同数值位于两份报告的共有前序记录中时，旧校验器仍输出一致。读取函数现在拒绝非标准数值常量，以及转换后超出有限浮点范围的数值，避免上述溢出掩盖差异。大整数仍按整数解析，普通有限浮点数保持原解析行为；本改动不建立任意精度小数比较保证。

嵌套检查先验证运行时实际行为：本机 Python 3.13.15 可接受 2,000 层数组，10,000 层触发未捕获的 `RecursionError`。命令行入口现在将读取或比较时的该异常转换为非零退出和 `UNVERIFIED: report nesting exceeds supported depth`，不打印 traceback，不另设固定深度限制；实际可处理深度取决于 Python 运行时。

新增五项命令行测试覆盖两份输入中的非标准数值、正负浮点溢出、共有前序数值差异、10,000 层嵌套，以及正常数值、布尔、null 和数值样式字符串的兼容性。先复现失败，再验证完整 19 项测试通过；已保存的第 34→35 条报告仍通过离线校验。测试沿用现有 CI 入口。本轮未执行新回调，执行停点仍为第 35 条返回、第 36 条未进入。

### 2026-11-28 离线报告读取拒绝重复 JSON 字段

证据等级为 `Sample verified`。通过实际命令行复现：报告同一对象内重复出现返回标志时，默认 JSON 解析仅保留最后一个值，前面的否定状态会被丢弃，最终仍输出一致。重复整个窗口、重复相同值，以及字段名经 Unicode 转义解码后重名，也会出现这种静默覆盖。

新增报告读取函数在构建每个 JSON 对象时拒绝重复字段，适用于两份输入的所有嵌套层级。发现重复后以非零状态退出并输出 `UNVERIFIED`，不输出一致结果；不同对象中的同名字段仍可正常使用。该检查发生在文件解析阶段，已经解析成字典的数据无法恢复被丢弃的重复字段，因此调用方需要使用该读取函数或命令行入口。

新增四项命令行测试分别覆盖两份输入，修复前复现八次预期失败；修复后完整 14 项校验器测试通过，已保存的第 34→35 条报告仍通过离线校验。测试沿用现有 CI 入口。本轮仅修复报告解析，未产生新的原生执行证据，执行停点仍为第 35 条返回、第 36 条未进入。

### 2026-11-28 离线报告校验器补齐前序进入和返回证据检查

证据等级为 `Sample verified`。合成报告复现两类误判：两份报告的共有前序记录均缺少返回字段，或均声明 `target_entered=false` 时，旧校验器仍输出一致。原因是共有前序只比较内容是否相等，并仅在返回字段存在时检查其值；一致的坏记录因此被接受。

校验器现在要求每条已完成记录的三个进入标志均为 JSON 布尔 `true`，且至少包含一个明确为 `true` 的返回字段；同时存在的返回字段仍须全部为真。保留旧版 `returned=true` 和可省略汇总字段的支持。没有明确进入或返回证据的旧报告现在判为未验证，不从两份报告内容相等推断已经执行。

新增回归用例在修改校验器前产生 18 次预期失败，修复后共 10 项测试通过，包含正常命令行输出和两种异常输入的非零退出、`UNVERIFIED` 提示及无成功输出检查。已保存的第 34→35 条报告仍通过该离线工具；该检查仅验证报告间的一致性，不构成新的原生执行证据。测试命令已加入 CI 和贡献指南。本轮未执行新的回调，已有执行停点仍为第 35 条返回、第 36 条未进入。

### 2026-11-28 第三十五条第一份默认栈字符串析构

证据等级为 `Sample verified`。新增私有观察器连续执行第三十五条 `0x2884cc -> 0x2484b8`，返回 VM 后停在第三十六条入口前，下一游标为 `0x10b5e8`。下一包装器及目标为 `0x288530`、`0x26c858`；尚未执行该作用域入口。完整前序报告逐字段相等，前 34 条账本记录一致。[证据摘要](../platforms/bytedance/tomato/evidence/callback35_first_default_string_destructor_checkpoint_20261128.json)

本次参数对应第一份默认字符串的构造记录：对象及载荷地址相等，头部和八字节载荷逐字节相等，length=0、capacity=8，载荷具有当前存活的八字节分配记录。原始析构函数执行一次 free PLT 和一次匹配的 Bionic free，按原始指令顺序写回 vtable、清零 payload 指针并恢复 capacity/length。栈对象未被释放，deleting destructor 和 operator delete 未进入。

新窗口接管第三十三、三十四条的两块已释放载荷，结合本次载荷对三个不同分配地址实施访问检查。两份已重置头部继续保持只读，旧载荷继续不在存活账本中；仅允许本次原始 libc free 路径访问已释放载荷。至本停点，三份默认栈字符串均已重置，其三块载荷均已释放。缓存标识字符串、引用计数、递归锁及其他存活分配保持；descriptor、相邻字节、SP 和被调用者保存寄存器通过检查。

新增窗口含 833 个指令观察点、74 次写入，包含返回后的调度段。原始 malloc/free/gc/flush 计数由 653/331/4/10 变为 653/332/4/10，无新增显式服务或 allocator gc/flush。完整前序投影与 22 种损坏报告拒绝检查通过，通用校验器输出 `returned=35 next_unentered=36`。新增 39 项合成观察器检查覆盖三块载荷、libc 内外访问、相邻范围重叠、两份保留头部写入拒绝及下游观察器转发；它们验证观察器，连续主路径提供原始 Bionic 执行证据。

原始观察器、报告、访问检查和日志保留本地，摘要记录七份来源的 SHA-256。第三十四条已归档的七份来源哈希保持。结论限于离线受控样本；第三十六条未进入，完整独立 signer、线上接受和主机并发仍未验证。

### 2026-11-28 第三十四条第二份默认栈字符串析构

证据等级为 `Sample verified`。新增私有观察器连续执行第三十四条 `0x2884cc -> 0x2484b8`，返回 VM 后停在第三十五条入口前，下一游标为 `0x10b5c4`。下一包装器及目标仍为 `0x2884cc`、`0x2484b8`，其参数对象身份尚未核验。完整前序报告逐字段相等，前 33 条账本记录一致。[证据摘要](../platforms/bytedance/tomato/evidence/callback34_second_default_string_destructor_checkpoint_20261128.json)

本次参数与第二份默认字符串的原始构造记录对应：对象及载荷地址相等，栈对象头部和八字节载荷逐字节相等，length=0、capacity=8，载荷具有当前存活的八字节分配记录。原始析构函数执行一次 free PLT 和一次匹配的 Bionic free，依次写回 vtable、清零 payload 指针并从原库常量恢复 capacity/length。栈对象未被释放，deleting destructor 和 operator delete 未进入。

新窗口接管第三十三条已释放载荷的访问检查，只允许原生分配器在本次已验证 free 内访问两块已释放载荷，并继续保护第三十三条对象的重置头部。分配账本仅移除本次载荷；前一载荷继续保持已释放状态，缓存标识字符串、引用计数、递归锁和其他存活分配保持。descriptor、相邻字节、SP 和被调用者保存寄存器均通过检查。

新增窗口含 688 个指令观察点、71 次写入，包含返回后的调度段。原始 malloc/free/gc/flush 计数由 653/330/4/10 变为 653/331/4/10，无新增显式服务或 allocator gc/flush。私有报告校验器通过完整前序投影与 22 种损坏报告拒绝检查；通用校验器输出 `returned=34 next_unentered=35`。新增 27 项合成观察器检查覆盖两块已释放载荷、libc 内外访问、相邻范围重叠、保留头部写入拒绝及下游观察器转发。这些检查验证观察器，连续主路径提供原始 Bionic 执行证据。

原始观察器、报告、访问检查和日志保留本地，摘要记录七份来源的 SHA-256。第三十三条已归档的七份来源哈希保持。结论限于离线受控样本；第三十五条未进入，完整独立 signer、线上接受和主机并发仍未验证。

### 2026-11-28 第三十三条默认栈字符串析构

证据等级为 `Sample verified`。新增私有观察器连续执行第三十三条 `0x2884cc -> 0x2484b8`，返回 VM 后停在第三十四条入口前，下一游标为 `0x10b5a4`。下一包装器及目标仍为 `0x2884cc`、`0x2484b8`，但其参数对象身份尚未核验。完整前序报告逐字段相等，前 32 条账本记录一致。[证据摘要](../platforms/bytedance/tomato/evidence/callback33_default_stack_string_destructor_checkpoint_20261128.json)

入口探针确认本次对象是早先默认构造的栈字符串：length=0、capacity=8，载荷仍属于当前存活分配，且与缓存标识字符串及其他保留区域分离。原始析构函数依次写回 vtable、清零 payload 指针、从原库常量恢复 capacity/length；执行一次原始 free PLT 和一次匹配的 Bionic free，并进入一次原始 allocator flush。分配账本仅增加一次载荷释放，栈对象未被释放，deleting destructor 和 operator delete 未进入。释放后的载荷不再作为存活字节比较，原生读写只允许出现在该次 libc free 内。

新增窗口含 1357 个指令观察点、161 次写入，包含返回后的调度段。缓存标识字符串、引用计数、已解锁的递归锁及其他存活分配保持；descriptor、相邻字节、SP 和被调用者保存寄存器通过检查。原始分配器计数由 malloc/free/gc/flush=653/329/4/9 变为 653/330/4/10，无新增显式服务调用。

私有报告校验器通过完整前序投影与 20 种损坏报告拒绝检查；归档通用校验器输出 `returned=33 next_unentered=34`。本轮重新执行同一原生析构组件的 16 项双基址 native/model 对照和 10 项失败回滚检查，均通过；这些组件测试使用显式合成 free 服务，连续主路径执行原始 Bionic 分配器。入口对象身份确认后，主动停止第一次尚在初始化的试跑，加入精确身份断言并完整重跑；该中止试跑不计为执行证据。

原始观察器、报告与日志保留本地，摘要记录七份来源的 SHA-256。全库 706 份 Python 源码编译检查、6 项公开数据扫描器测试和 4 项 Rust 单测通过。结论限于离线受控样本；第三十四条未进入，完整独立 signer、线上接受与主机并发仍未验证。

### 2026-11-28 第三十二条缓存字符串作用域退出

证据等级为 `Sample verified`。新增私有观察器连续执行第三十二条 `0x288540 -> 0x26c9d0` 并返回 VM，随后停在第三十三条入口前。下一游标为 `0x10b584`，下一包装器及目标分别为 `0x2884cc`、`0x2484b8`。完整前序报告逐字段相等，前 31 条账本记录一致。[证据摘要](../platforms/bytedance/tomato/evidence/callback32_identifier_scope_leave_checkpoint_20261128.json)

本次作用域退出实际进入一次匹配 libc 的解锁函数。状态位与 owner 写入符合独立递归锁计算，作用域、描述符及邻接内存、栈指针和被调用者保存寄存器通过检查。缓存持有的 CRC 源字符串及其载荷继续存活，引用计数在入口和下一停点均为 1。新增窗口含 718 个指令观察点和 66 次写入，包含返回后的调度段，新增分配器事件与显式服务调用均为零。

最后一次解锁和递归层数减一的两项独立原生对照通过。私有报告校验器通过完整前序投影与 13 种损坏报告拒绝检查。通用校验器以 `--returned 32` 验证成功，输出 `returned=32 next_unentered=33`。摘要记录六份本地来源的 SHA-256。本结论覆盖离线受控样本，完整独立 signer、线上接受及主机并发仍未验证。

### 2026-11-28 第三十一条诊断作用域返回

证据等级为 `Sample verified`。新增私有观察器连续执行原始 ARM64 库，从已验证的第三十条返回点推进到第三十一条 `0x288530 -> 0x26c858` 返回，并停在第三十二条入口前。下一游标为 `0x10b55c`，下一目标为 `0x26c9d0`。完整前序报告逐字段相等，前 30 条账本记录一致。[证据摘要](../platforms/bytedance/tomato/evidence/callback31_identifier_scope_checkpoint_20261128.json)

本次参数指向仍存活的 CRC 源字符串。观察到一次原始 libc 锁入口及一次内部递归锁辅助函数入口，作用域、锁状态、owner、栈指针和被调用者保存寄存器均通过检查。返回后的 VM 指令将引用计数从 2 降到 1，缓存持有的字符串及其载荷继续存活。新增窗口含 1248 个指令观察点和 115 次写入，包含返回后的调度段，新增分配器事件与显式服务调用均为零。

首次试跑在新观察器的锁写入范围断言处停止。原始 libc 的导出锁函数调用 `0x68890` 的内部辅助函数，实际写入超出导出符号的函数长度。修正后同时检查辅助函数原始字节和具体写入指令，完整重跑通过。独立首次加锁及同线程递归加锁两项对照通过。

私有报告校验器通过完整前序投影与 11 种损坏报告拒绝检查。归档通用校验器以 `--returned 31` 验证成功，输出 `returned=31 next_unentered=32`。原始日志与观察器保留在本地，摘要记录六份来源的 SHA-256。本结论覆盖该离线受控样本，完整独立 signer、线上接受及主机并发仍未验证。

### 2026-11-28 雷电实例中的 reader 安装包核对

证据等级为 `Sample verified`。只读打开雷电用户数据分区，从 Android 的 `system/packages.xml` 找到 `com.dragon.read` 的安装目录和版本号 `72532`。该目录仅有一份 APK。安装的 `base.apk` 长 135258081 字节，SHA-256 为 `95889d1a1ad0b11ed2451eedf0389516e1382640182026e82eb515e04fbc04fd`，与三份本地 APK 样本均一致。

对摘要相同的本地样本执行 `apksigner verify --verbose --print-certs SAMPLE.apk`，v1、v2、v3 均通过。唯一签名者的证书 SHA-256 为 `1a5a89132e82ed5b9b2aa05cbf138b6a00096326cf90a1c17480aa0af1f0a163`，与包管理记录中该应用引用的证书 DER 摘要一致。此对照确认了本机样本的身份。发行渠道仍缺独立来源验证。

该实例中五份日期标为 11 月 2 日的 VM9 日志均为零字节。现有回放的最后一条已验证事件仍是第三十条返回，第三十一条返回及其后的停点仍需运行记录。[回放证据摘要](../platforms/bytedance/tomato/evidence/callback30_pthread_checkpoint_20261127.json)

### 2026-11-28 原客户端声明的 instrumentation 入口

证据等级为 `Static only`。对 SHA-256 为 `95889d1a1ad0b11ed2451eedf0389516e1382640182026e82eb515e04fbc04fd` 的 72532 版 APK 执行 `aapt dump xmltree SAMPLE.apk AndroidManifest.xml`，清单中唯一的 `instrumentation` 为 `CommonInstrumentation`，目标进程为 `com.dragon.read:smp`。

用 Androguard 核对原包的 27 个顶层 DEX。`classes23.dex` 中的 `CommonInstrumentation.callApplicationOnCreate` 先调用父类，再按启动参数选择监听器。接口 `Lpu0/a;` 在这些 DEX 中仅有一个直接实现，位于 `classes21.dex`。该实现处理组件唤醒信息，创建 `PassData` 和 `WakeUpLog`。上述方法中未见 VM 回调进入、返回或停点的直接记录。此结果限于该清单入口及其直接监听器。第 38 条仍缺运行证据。

### 2026-11-29 原客户端的 Android 原生跟踪入口

证据等级为 `Static only`。核对 72532 版原 APK 的 SHA-256 后，枚举包内 `lib/arm64-v8a/` 的 139 个 ELF 共享库。用 pyelftools 检查各库 `.dynsym` 的未定义符号，没有发现以 `ATrace_` 或 `atrace_` 开头的直接导入。目标库 `libmetasec_ml.so`（SHA-256 `712384bd0e310fded0ae9b6441c2a264dd356dfaf1ef42d2ebc3c790fdd9269c`）中也未检出这两个字节前缀或 `trace_marker` 字面量。同包对照中，`libjato.so` 和 `libkrypton.so` 含有 `ATrace_beginSection`、`ATrace_endSection` 字面量，`libmonitorcollector-lib.so` 含有 `trace_marker`。字面量不证明执行，也未建立这些库与第 38 条回调之间的对应关系。

### 2026-11-29 API 28 雷电实例的 atrace 采集对照

证据等级为 `Sample verified`。在新建且已开机的 API 28 实例上执行 `adb shell atrace --list_categories`，工具报告 `No trace folder found`。随后运行一秒系统采集 `adb shell atrace -t 1 -b 4096 am view gfx`，退出码 255，标准输出为零字节。两个常用 tracing 路径均不存在，设备的 `/proc/filesystems` 也没有列出 `tracefs` 或 `debugfs`。本轮到此结束，未启动 reader；空文件不能说明回调有没有发生。原始对照位于私有采集目录 `reader_atrace_20261129_0148`，`control_stderr.txt` 的 SHA-256 为 `399dafa5147642e5e6c7a0237e145bbaa0fa75d334771576d91c00811555830d`。

### 2026-11-29 原客户端冷启动超时后的首帧

证据等级为 `Sample verified`。在新建的 Android API 28 雷电实例上，从桌面入口首次启动 72532 版原客户端。安装后的 APK SHA-256 与下节样本一致。安装前窗口焦点已指向 System UI 无响应弹窗，启动前日志 `before_launch.log` 第 135、137 行记录进程为 `com.android.systemui`、原因是执行 `KeyguardService` 超时。该记录不足以解释 reader 启动耗时。

`am start -W` 报告 `timeout`，等待 11694 ms。随后在 `startup.log` 第 1032、1033、1034 行，同一主线程依次记录 SplashActivity 的创建、启动、恢复。第 1037 行的 `am_activity_launch_time` 报告 54309 ms，第 1038 行的 `Displayed` 同样报告 54.309 秒；两者描述同一次显示。随后该进程的 `gfxinfo` 报告已渲染 4 帧，窗口焦点已指向 SplashActivity。结果仅覆盖这次模拟器运行和启动页显示；这些系统事件没有记录 VM 第 38 条回调的返回。

本地采集目录为 `reader_cold_start_20261129_0051`。`before_launch.log`、`startup.log`、`gfxinfo.txt` 的 SHA-256 依次为 `ec96c904d9642e8f1e874649829c07e36fb8ea323be83e7f11428c86a6a88af5`、`0face38b43b4fbe2e440545bd50147167d73101ed6eb1818e2e140fa32bdb6e4`、`2a8d3ad4a5586ff33a6a2508da6f38dce13768348aad155e0764eff4f320b244`。复用下节的事件顺序校验命令，将输入换为本次 `startup.log`、起始行换为 1006，可得到事件行号 `[1032, 1033, 1034]`。

### 2026-11-29 从关机磁盘核对 reader 的原生崩溃与无响应报告

证据等级为 `Sample verified`。只读打开雷电 0 号实例的 `data.vmdk`，从第 2 分区的 `/system/dropbox`（Android 挂载路径为 `/data/system/dropbox`）读取系统报告。下表四份报告均标记为 `com.dragon.read v72532 (7.2.5.32)`。时间取自 DropBox 条目名并转换为 UTC+8。SHA-256 按报告内容的原始字节计算，gzip 文件先解压。

| 条目时间 | 进程和事件 | 报告内容 SHA-256 |
| --- | --- | --- |
| 11 月 4 日 07:59:38 | reader 主进程原生崩溃 | `361ea05bcc1fb5bf7df5beb30a2796b3d72d17598de6c6ec71c4013010f6cc39` |
| 11 月 4 日 21:23:52 | reader 主进程输入分发超时 | `16ace68dc4cd65d2ddf4eff84a9313735ddce707f6944016354c96080dc662e6` |
| 11 月 5 日 14:01:35 | reader 主进程原生崩溃 | `36fe42c38f36c8dd1c002f8985e173d223eac2beb8071e86ec5ba1b758c80381` |
| 11 月 5 日 14:46:06 | 独立下载进程的服务执行超时 | `10feadc46d0c26d4f48ebdc5d04a2bfc589a699ef547be1bd56cd423a94516a7` |

两次原生崩溃的 TID 均与 reader 进程 PID 相同，信号均为 `SIGSEGV / SEGV_ACCERR`。栈顶位于系统 `libart.so`，其后两帧均来自雷电系统 Java 补丁目录中的 `libjavahelper.so`。两份报告的前三帧逐一比较，模块路径和模块内相对 PC 均相同。这说明主线程上重复出现了同一崩溃位置。报告本身不足以判定哪个组件引入了错误，也没有提供当时 APK 的文件哈希。

同一关机磁盘的 `/data/system/packages.xml` 中只有一条 `com.dragon.read` 安装记录，版本码为 72532。首次安装和最后更新时间均为 2026-10-28 02:19:43（UTC+8），早于上述两次原生崩溃。按记录的 `codePath` 读取安装目录，其中只有一个 APK；对 `base.apk` 流式计算的 SHA-256 与工作区 `_runtime_72532.apk` 完全相同，均为 `95889d1a1ad0b11ed2451eedf0389516e1382640182026e82eb515e04fbc04fd`。两次崩溃的版本和时间与这次安装一致。哈希来自关机镜像，不能据此排除安装目录中的文件曾在包管理器之外发生变化。

另核对 `/data/tombstones` 保留的 10 份编号转储。7 份的故障进程名为 `com.dragon.read`，其内存映射均列出上述安装路径的 `base.apk`。其余 3 份的故障进程栏为 `<pre-initialized>`。下文用同一 PID 的应用绑定记录核实这 3 份的应用身份，并用完整转储补全两份 DropBox 摘要省略的映射信息。

对这 7 份转储，只取故障线程的第一段 `backtrace`，用 PID 是否等于 TID 判断主线程，按模块路径和模块内相对 PC 逐帧比较。7 份均为 `SIGSEGV`，栈顶分为两组：

| 编号转储 | 故障线程与信号码 | 重复位置及其范围 |
| --- | --- | --- |
| 04、08 | 主线程，`SEGV_MAPERR` | 栈顶在 `libart.so` 的 `art::ClassLinker::LinkVirtualMethods`。两份从第 0 帧到第 8 帧一致，第 9 帧开始分开。04 的栈记录了 `ActivityThread.handleBindApplication`；08 保存的 256 帧没有该方法，无法由此确定它的生命周期阶段。 |
| 00、01、02、03、09 | 非主线程，`SI_KERNEL` | 五份在 `boot.oat` 内命中同一栈顶位置，符号显示 `java.lang.System.currentTimeMillis [DEDUPED]`。从第 1 帧开始出现差异，五份已记录的调用链共有三种。共享的编译代码符号不足以单独归因于读取时间的逻辑。 |

进一步核对这五份转储的故障线程。01、02、03、09 的第 1 帧都是 `AbstractQueuedSynchronizer$ConditionObject.awaitNanos`，后续依次可见 `ScheduledThreadPoolExecutor$DelayedWorkQueue.poll` 和 `ThreadPoolExecutor.getTask`。01、02、03 的 15 帧按模块路径和相对 PC 全部相同；09 的前 10 帧与 01 相同。00 走的是另一条调用链：第 1 帧是 ART 静态调用桩，第 7 帧才到 reader 的 `classes3.dex` 方法 `al2.g.d`。

对两条调用链分别核对字节码。雷电 0 号实例配置引用的只读系统盘中，`/system/framework/boot.vdex` 的 SHA-256 为 `f3da88440601be479652d9923890e5c0ba7fdf5c4c81df1c2f0d718355877f2b`。用 dexlib2 2.5.2 解码其中的 CompactDex，`ConditionObject.awaitNanos(J)J` 有 3 条调用 `System.nanoTime()` 的指令，未见调用 `System.currentTimeMillis()`；Android 9 对应源码用单调时钟计算等待期限及剩余时间。在前述哈希已核对的 72532 版 APK 中，`classes3.dex` 的 `al2.g.d()V` 有 2 条调用 `System.currentTimeMillis()` 的指令。因此，这五次崩溃的共同点是编译代码位置；四次发生在线程池取任务的限时等待路径，一次经过应用方法。静态调用点数量不能确定崩溃发生时走到了其中哪一次，也未解释致命信号的起因。[Android 9 参考实现](https://android.googlesource.com/platform/libcore/+/android-9.0.0_r1/ojluni/src/main/java/java/util/concurrent/locks/AbstractQueuedSynchronizer.java)

这五份完整转储还各自保留了一段主线程栈。按 Android 的线程段分隔符拆分，在后续线程段中要求进程名为 `com.dragon.read`、PID 与故障进程一致、TID 等于 PID，每份都恰好匹配一段。取该段的 `backtrace` 得到下表。线程栈反映采集该线程时的状态，无法给出操作持续时间。

| 转储编号 | 采集时主线程的位置 |
| --- | --- |
| 00 | 顶帧为 ART 的 `ClassLinker::ResolveMethod`，下面可见解释器执行虚方法调用。 |
| 01 | `IPCThreadState::waitForResponse` 等待 Binder 回复，第 8 帧为媒体会话服务的 `ISessionManager$Stub$Proxy.createSession`。 |
| 03 | 同样在等待 Binder 回复，第 8 帧为活动管理服务的 `IActivityManager$Stub$Proxy.registerReceiver`。 |
| 02、09 | 栈顶包含 futex 等待，第 3、4 帧分别为 debuggerd 信号处理函数和 ART 的 `SignalChain::Handler`。这份等待栈不能用来推断信号处理之前的应用锁竞争。 |

五份报告在故障线程分组中仍属同一组。两次 Binder 等待涉及不同服务；仅凭截取到的主线程栈，不能确定任一服务与后台线程收到的致命信号存在因果关系。

先取上述七份具名转储和两份 DropBox 摘要作为分组校验器的九份输入。其中两份摘要落在 `SuspendVM()`。这组输入覆盖三个栈顶位置，位置记录的是收到信号时正在执行的代码。

使用[崩溃分组校验器](../platforms/bytedance/tomato/python/check_tombstone_groups.py)可直接复算。将报告路径按顺序传给 `python check_tombstone_groups.py --process com.dragon.read`，支持普通文本和 gzip。这里的输入顺序为上表两份原生崩溃报告（按时间先后），再接编号 00、01、02、03、04、08、09 的完整转储。不要加入 ANR 报告。输出按输入序号（从 1 开始）列出各组及其中的主线程数量。实测得到输入 1、2 一组（2 个主线程），输入 3、4、5、6、9 一组（0 个主线程），输入 7、8 一组（2 个主线程）。

分组使用故障线程第 0 帧的模块路径和模块内相对 PC，同时保留 ABI、信号、信号码及报告提供的 Build ID。缺少 Build ID 时，路径及位置相同无法证明跨构建的代码相同。两份 DropBox 报告内层进程名均为 `<pre-initialized>`，工具在外层进程名匹配且两层 PID 一致时接受此占位名。重复内容（含 gzip 副本）、身份冲突或缺少故障线程第 0 帧均导致整次命令校验失败。

指定 `--frames N` 可比较从 `#00` 开始的连续 N 帧。任一报告在 N 帧前结束、出现帧号跳跃或缺少模块路径，命令会指出输入序号和预期帧号。对上述九份报告，`--frames 10` 可分开两份类链接崩溃，`--frames 11` 可进一步分开线程池记录 09 与 01、02、03。

单独比较 11 月 4 日、5 日的两份 `SuspendVM()` 报告，`--frames 91` 得到一组，`--frames 92` 得到两组。按模块路径和相对 PC 对齐两份故障主线程栈，11 月 4 日共 112 帧，11 月 5 日共 150 帧。两份的 `#00` 至 `#90` 一致，最后一个共同前缀帧是 `ActivityThread.handleBindApplication`。11 月 4 日的 `#91` 为 `ActivityThread$H.handleMessage`，11 月 5 日的 `#91` 为 `art_quick_invoke_stub`，到 `#129` 才回到同一 `handleMessage` 位置。自此到各自栈底的 21 帧逐一相同。11 月 5 日多出的 38 帧中，`#96` 至 `#127` 的模块均标为 `frida-agent-64.so`。两份栈均未提供 Build ID；这些帧能确认当时记录到的调用路径，无法据此认定代理导致了崩溃。

对同一关机镜像中的七份完整编号转储，逐份校验 `memory map` 标注的行数，读取故障线程及同一 PID 下其他线程的 `backtrace`。下表仅计模块路径 `/memfd:frida-agent-64.so`。每份报告内的 TID 均不重复。两份 DropBox 摘要缺少完整映射表，不计入此表。

| 转储编号 | 已记录线程数 | 总映射行数 | 目标模块映射行数 | 故障线程中的目标帧 | 含目标帧的其他线程数 | 其他线程中的目标帧数 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 00 | 193 | 5437 | 9 | 0 | 24 | 79 |
| 01 | 175 | 4933 | 9 | 0 | 17 | 79 |
| 02 | 193 | 5319 | 9 | 0 | 20 | 76 |
| 03 | 187 | 5154 | 0 | 0 | 0 | 0 |
| 04 | 59 | 2800 | 9 | 0 | 1 | 15 |
| 08 | 254 | 6951 | 9 | 0 | 1 | 3 |
| 09 | 213 | 6226 | 0 | 0 | 0 | 0 |

在脚本目录运行 `python check_tombstone_module.py --process com.dragon.read --module /memfd:frida-agent-64.so`，末尾依次传入上表七份未压缩的完整转储路径，即可复算各列。输出顺序与输入相同。仅把线程回溯中的连续编号帧计作调用帧。映射表截断或行数不符会导致校验失败。[模块统计校验器](../platforms/bytedance/tomato/python/check_tombstone_module.py)

01、02、03 的故障线程均在线程池限时等待路径上，用上节的 `--frames 15` 复算，这三份转储的 15 帧属于同一组。01、02 有上述模块的映射和其他线程帧，03 在采集时两处均无匹配。因此，观察到相同的故障线程栈不能作为该模块参与崩溃的证据。这些转储无法判断采集前该模块是否曾加载或卸载。

逐份核对上述两份 DropBox 报告的符号栈，两次故障发生时第 0 帧均为 `art::Dbg::SuspendVM()`，第 10 帧为 `XposedBridge.hookMethod`，第 28、34 帧来自雷电的 `JavaPatchEntry`，第 80、86 帧来自 Android 框架内的 `LDJavaHotPatchHelper`，第 90 帧为 `ActivityThread.handleBindApplication`。由此可以把故障场景定位到应用绑定期间，雷电 Java 热补丁正在注册方法钩子，主线程在 ART 的暂停虚拟机函数内收到信号。栈只记录了出错时的调用位置，无法判定造成访问异常的初始原因。

11 月 28 日的独立冷启动可作对照：`startup_extended.log` 第 610、611、623 至 625 行记录同一绑定入口下的补丁初始化抛出 DEX 映射异常，第 1478 行仍记录到该进程主线程的启动页 `onResume`。这一次有 Java 异常后继续运行的证据，11 月 4、5 日的两份报告则记录了致命原生信号；不能单凭绑定入口相同就合并统计。

输入超时报告记录等待队列长度为 2，队首事件已等待 39606.1 毫秒。附件中有 system_server 和输入法的线程转储，缺少 reader 主线程转储，无法还原该线程当时的调用栈。下载服务超时归属于 `com.dragon.read:downloader`；报告中 12.084 秒采样窗口内的 76% CPU 为这个下载进程的统计。这些历史记录与 11 月 28 日冷启动及离线 VM 回放属于不同运行。

### 2026-11-29 三份启动期转储的 reader 归属和同次崩溃配对

证据等级为 `Sample verified`。完整转储 05、06、07 的故障线程均为主线程，进程栏均为 `<pre-initialized>`。三份各自的 `XposedInit` 日志都在与故障线程相同的 PID、TID 下记录了 `AppBindData`，其中 `ApplicationInfo` 指明 `com.dragon.read`。三份映射表均有 27 个不同的 DEX 名称，来源路径与关机镜像包管理器登记的 reader 安装目录及 `base.apk` 一致。这把安装路径联系到各次崩溃，崩溃当时 APK 的完整字节哈希仍未记录。

| 编号 | 绑定日志时间（UTC+8） | 完整转储 SHA-256 | 故障线程总帧数 | 其中代理帧数 |
| --- | --- | --- | ---: | ---: |
| 07 | 11 月 1 日 04:55:04.261 | `423ab49f5de26f2b20fd9814273c15955ea250c817239de3d46fb7f205591bda` | 112 | 0 |
| 05 | 11 月 4 日 07:59:29.895 | `7115392337cdc53d77e29696b40fda9a480420e16adabc0b225f5ca8f3372f03` | 112 | 0 |
| 06 | 11 月 5 日 14:01:24.695 | `d0cda66c16632e27217108a89b104c4b3c0313ff55b39d6dc2fdaffcb3d84b51` | 150 | 32 |

对两份 `data_app_native_crash` 摘要解压，从首行 `*** ***` 标记起取至最后一个故障线程栈帧，仅去掉结尾换行。分别与三份编号转储的起始字节比较，并要求匹配内容之后紧接空行。六组交叉比对只有两个匹配：11 月 4 日对应 05，11 月 5 日对应 06。两份 `SYSTEM_TOMBSTONE` 的内层正文也分别与 05、06 的前 98,304 字节完全相同，之后为截断标记。两类 DropBox 记录各自指向这两次事件。07 的绑定时间更早，PID 也不同。

用上节两个校验器复算时，`--process '<pre-initialized>'` 对应原始转储的进程栏。对 07 和 05 指定 `--frames 112`，两次记录到的全部故障帧按模块路径和相对 PC 相同。对 07、05、06 指定 `--module /memfd:frida-agent-64.so`，每份都有 9 条代理映射，另有 6 个非故障线程共包含 26 个代理帧。只有 06 的故障线程栈也出现该代理。三次均在应用绑定时到达 `SuspendVM()`，现有转储无法确定引发信号的原因。

10 份编号转储各有不同的故障 PID。将上述 DropBox 记录归并到对应的编号转储后，按故障栈顶统计，应用绑定期间的 `SuspendVM()` 有 3 次，`ClassLinker::LinkVirtualMethods` 有 2 次，`boot.oat` 的共享时钟位置有 5 次。这些转储全部可关联到 reader。这个样本集缺少其他应用的对照记录。

将三份转储与 11 月 28 日的冷启动按同一组主线程日志对齐。三个时间点依次取 `XposedInit` 的 reader 应用绑定记录、`ModuleManager` 的 `Loading class com.android.javapatch.JavaPatchEntry` 和 `JavaPatchEntry` 的 `hook com.dragon.read`。每次均要求发出日志的 PID 和 TID 等于该次 reader 主进程 PID。转储中重复收录的同一行只计一次。下表用同一次运行的日志时间戳相减。

| 运行 | 从绑定日志到类加载日志 | 从类加载日志到补丁日志 | 补丁日志之后的主线程证据 |
| --- | ---: | ---: | --- |
| 11 月 1 日，07 | 26 ms | 7,344 ms | 13 ms 后记录两条 `libnb` 查询；转储栈顶为 `SuspendVM()`。 |
| 11 月 4 日，05 | 40 ms | 8,000 ms | 7 ms 后记录同样两条查询；转储栈顶为 `SuspendVM()`。 |
| 11 月 5 日，06 | 10,064 ms | 10 ms | 8 ms 后记录同样两条查询；转储栈顶为 `SuspendVM()`。 |
| 11 月 28 日，冷启动 | 320 ms | 83,346 ms | 497 ms 后记录补丁初始化失败；60,549 ms 后启动页进入 `onResume`。 |

三份转储中的两条 `libnb` 记录分别查询原生桥接层的兼容性和路径支持。日志没有给出查询结果或主线程收到致命信号的精确时刻。11 月 28 日样本在类加载日志与补丁日志之间的间隔最长，之后仍进入启动页；这个区间的长短不能单独区分上述两种结局。11 月 29 日的独立对照在 `startup.log` 第 1034 行记录 `onResume`，6,771 ms 后在第 1038 行由 ActivityManager 记录 `Displayed`。这份日志没有上述补丁标记。

对 11 月 28 日的 `startup_extended.log`，三个共同标记对应行号 95、106、609，异常和启动页恢复分别对应 610、1478。下列命令用原始时间戳复核从第 609 行到第 1478 行的 60,549 ms。`--event` 的值保留原始消息的前导空格。三份转储的校验依据为各文件的 SHA-256 及故障线程内嵌日志；两份冷启动日志的 SHA-256 见各自的采集记录。

```sh
python check_logcat_event_sequence.py startup_extended.log --process com.dragon.read --start-line 62 --timestamps \
  --event 'JavaPatchEntry= hook com.dragon.read' \
  --event 'am_on_resume_called=[0,com.dragon.read.pages.splash.SplashActivity,RESUME_ACTIVITY]'
```

### 2026-11-29 来宾低内存报告与三次启动崩溃的时间对照

证据等级为 `Sample verified`。关机磁盘的 Android DropBox 目录中保留了一份 `system_server_lowmem` 报告。条目时间为 11 月 6 日 03:46:37.816（UTC+8），比十份编号转储中最后写入的 06 晚 13 小时 45 分 01.955 秒。前者取自 DropBox 文件名中的 Unix 毫秒，后者取自 ext 文件修改时间。低内存报告中的 reader 前台 PID 与十份转储的故障 PID 逐一比较，均不同。

报告主题写有 `2048MB total`。进程表将 `com.dragon.read` 列为 `fore TOP` 和 `top-activity`。任务的 `mRootProcess` 指向相同 PID，`mResumedActivity` 与 `ResumedActivity` 均指向同一个 `MainFragmentActivity`。当时 Android 已把 reader 主页面列为恢复状态。报告是来宾快照，没有同期宿主机内存采样。5.200 秒后另有一个 `system_server_watchdog` 条目，其主题记录系统前台线程 `android.fg` 在等待 `ActivityManagerService` 监视器。两个时间戳是条目登记时间，无法据此推断阻塞的起因或持续时间。

对三份 `SuspendVM()` 转储按整行去重，统计嵌入的 Android `threadtime` 日志。每份只有 `tail end of log main` 和 `log main` 两段。下表首末时间均来自去重后的日志，所有记录的发出 PID 均等于各自的故障进程 PID。

| 转储 | 日志首末时间（UTC+8） | 去重后行数 | 覆盖时长 |
| --- | --- | ---: | ---: |
| 07 | 11 月 1 日 04:55:03.581 至 04:55:11.644 | 32 | 8.063 秒 |
| 05 | 11 月 4 日 07:59:28.982 至 07:59:37.942 | 35 | 8.960 秒 |
| 06 | 11 月 5 日 14:01:22.585 至 14:01:34.777 | 31 | 12.192 秒 |

三个故障线程头均记录 `SIGSEGV / SEGV_ACCERR`。所保存的日志没有 `lmkd`、`lowmemorykiller`、`am_low_memory`、`am_kill` 或 `am_proc_died` 标签，也缺少系统事件缓冲区和内核日志。11 月 6 日的报告能确认这台来宾曾报告低内存。三次崩溃发生时的可用内存、系统是否回收其他进程，仍无同期数据可核实。

另取每份转储文件修改时间前后各 5 分钟，对照磁盘保留的 245 个 DropBox 条目。07 的窗口内没有条目。05 的窗口内只有此前已配对的两个崩溃条目。06 的窗口内除这两个崩溃条目外还有一份 `system_server_wtf`，比转储写入早 14.230 秒。该条目由 `KernelWakelockReader` 报告 `/proc/wakelocks` 与 `/d/wakeup_sources` 均不存在。保留的 131 份 `system_server_wtf` 中有 129 份报告了同一主题和错误。上述窗口只覆盖这份磁盘镜像保留的条目。

复核时先对两份 gzip 报告解压。低内存正文 SHA-256 为 `e75bff4a32744ea3c363e0632630339c84fbf3e9ec31799b0e92de91a492b2ff`，watchdog 正文为 `c7e296cc0b0e7572ab3b8b4b2b0b6b20d36f98819932058fdc366af348ef1a3b`。在低内存正文用 `rg -n '^(Subject:|\s*fore\s+TOP.*com\.dragon\.read|\s*(mRootProcess=|mResumedActivity:|ResumedActivity:))'` 定位身份与活动记录。三份完整转储的哈希见上一节。

可在 Windows 采集端用[内存采样器](../platforms/bytedance/tomato/python/sample_android_memory.py)为后续运行保存同期计数。先选定 ADB 设备，然后运行 `python sample_android_memory.py --serial <设备序列号> --count 12 --interval 5`。可用 `--server-port` 选择本机已有的 ADB 服务。每行 JSON 包含 UTC 起点、采样耗时，以及 Windows 采集机和目标 Android 各自的总量、可用量（KiB）。Android 侧取自 `/proc/meminfo` 的 `MemTotal`、`MemAvailable`。连接云设备时，Windows 数值描述本地电脑，云服务宿主机的物理内存仍未知。

首次用真实 Windows 计数器和不可达的 ADB 目标连续采集两次，两个采样窗口均保留了 PC 数值并标出 Android 缺失；整批退出码为 1。回归用受控输入验证了 Android 数值解析和同批后续采样恢复。

11 月 29 日 19:52（UTC+8），通过 Sakura Frp 面板登记的 ADB 隧道连接到已完成启动的 Android 13 云手机。以 5 秒间隔采集三次，三行均有两端的可用内存。Android 的 `MemTotal` 均为 8,388,608 KiB，`MemAvailable` 依次为 6,563,780、6,572,116、6,541,580 KiB。同期 Windows 采集机的可用物理内存为 2,152,600、2,144,876、2,149,980 KiB。三次采样耗时分别为 432、350、200 ms。原始 JSONL 为 `cloudphone_frp_memory_20261129_195214.jsonl`，SHA-256 为 `13601635e66ff0b4f5e7c9fc7852fcd2b50c7868c745929e42811f0027c44ef1`。这次采样发生在另一台设备，不能补齐此前模拟器崩溃时的内存数据。

### 2026-11-29 云手机 reader 冷启动与配对内存采样

证据等级为 `Sample verified`。在同一台 Android 13 云手机上，启动前 `pidof com.dragon.read` 没有返回 PID。从已安装应用的桌面入口发起一次启动，保持应用数据。采集目录为 `cloudphone_reader_launch_20261129_200014`。`am start -W` 返回 `Status: ok`、`LaunchState: COLD`、`TotalTime: 1805`。目标窗口是主页 `MainFragmentActivity`。系统日志第 4 行是 reader 进程启动，第 10、15 行分别是启动页和主页的恢复事件。两条恢复事件具有相同的发出 PID 和 TID。在事件校验器中显式指定日志里的 TID 即可复核，两条事件间隔 170 ms。第 16、18 行的系统启动耗时事件和 `Displayed` 均报告 1805 ms。

以 Windows UTC 时钟记录采样开始时间，每 3 秒采一次，从启动命令前开始，共获得 11 对有效样本。Android `MemAvailable` 首次为 6,633,432 KiB，最低 5,819,324 KiB，末次为 6,038,740 KiB。同期 Windows 可用物理内存范围为 2,164,364 至 2,217,144 KiB。这些计数反映整台设备的可用内存。启动前后 `dumpsys activity exit-info com.dragon.read` 的结果逐字节相同。后续用 `dumpsys activity activities` 与 `dumpsys window displays` 核对，主页仍为恢复且获得焦点的 Activity，主进程 PID 与本次启动相同。

云手机安装包版本码同为 72532，文件长 186,613,854 字节，SHA-256 为 `2aebb1e98f96f8f4f66e136c435a6b93b6576d849f836d3d6e2028e44cacb36b`。雷电归档样本长 135,258,081 字节，哈希见前文。按两个 APK 的 ZIP 中央目录核对，两者均有 27 个顶层 DEX，`lib/<ABI>/*.so` 均只含 `arm64-v8a`。云手机包有 141 个匹配此路径的条目，归档包有 139 个。这些条目在 ZIP 中的存储大小总计分别为 70,955,274 和 30,168,687 字节，顶层 DEX 分别为 86,282,954 和 76,547,710 字节。本次成功启动仅验证云手机现有安装，设备与 APK 均不同，无法据此单独解释此前模拟器的崩溃。

本地一份标记为 `gadget` 的 APK 与云手机安装包的整包 SHA-256 一致。用 Android Build Tools 35.0.0 的 `apksigner verify --verbose --print-certs` 分别验证该文件和雷电归档样本，两份均通过 v1、v2、v3 签名验证，各有一个当前签名者。签名证书 SHA-256 分别为 `dad61dc4e25b467f7e723d36887f1dd740fa5c3d6ad1a70115ba54794d8df248`（云手机）和 `1a5a89132e82ed5b9b2aa05cbf138b6a00096326cf90a1c17480aa0af1f0a163`（雷电归档）。

两份 APK 内均无重名 ZIP 条目。按完整路径配对后，逐条解压并计算 SHA-256，21,769 个同名条目中有 21,767 个内容相同，包括 `AndroidManifest.xml`、26 个顶层 DEX 和全部 139 个共有的 `.so` 条目。内容不同的两个同名条目为 `classes3.dex` 和一个 v1 签名文件。该 DEX 从归档包的 8,234,720 字节增至云手机包的 9,270,624 字节，ZIP 存储方式也从 Deflate 变为不压缩。云手机独有的两个 `.so` 条目分别是 39,376,688 字节的 ELF 文件和 128 字节的非 ELF 文件；两份包各自独有的其余条目均为 v1 签名文件。这些结果确认了代码与签名差异，未测量差异对启动耗时的单独影响。

原始 `system_events.log`、`memory.jsonl` 和 `zip_comparison.json` 的 SHA-256 依次为 `c0a06d546b92807a7a70be1b88c0be2d72f001af2ac1a317fd3856b6762c1b81`、`65149cbe10b2524c7d38dbc16609fdc78d2e695ea77a2087e4b1ec566a80aed2`、`3d373170e4f17124cff80a7cfdbdf4b9da2d9fdfa6a546a3421b3d93892c2317`。

在同一台云手机上重新核对安装包 SHA-256，保持应用数据，连续执行三组冷启动和返回前台。每次冷启动前执行 `am force-stop`，确认 ActivityManager 已无该应用主进程记录，再从同一桌面入口启动。每次返回前台前按 Home 并核对桌面已恢复，重新打开后核对主进程 PID 与本组冷启动相同。六次结束时处于前台的均为 `MainFragmentActivity`。下表取 `am start -W` 返回的 `TotalTime`。

| 组别 | 冷启动（COLD） | 返回已有任务（HOT） |
| --- | ---: | ---: |
| 1 | 1671 ms | 440 ms |
| 2 | 1967 ms | 173 ms |
| 3 | 1784 ms | 159 ms |
| 中位数 | 1784 ms | 173 ms |

系统日志中恰有三条 reader 主进程启动记录，PID 各不相同，三条主页 `wm_activity_launch_time` 与表中冷启动耗时逐项一致。三次 HOT 的 `am start -W` 均报告将已有任务带到前台。此前独立测得的 1805 ms 落在本次冷启动范围内。表格仅取连续完成配对的三组；两次早期试采仅取得冷启动结果（2050、1909 ms），在校验 PID 时中断。后续按 ActivityManager 登记的主进程配对。采集目录为 `cloudphone_launch_pairs_20261129_210724`，原始 `observations.jsonl` 和 `system_events.log` 的 SHA-256 分别为 `713ef448f417fcf059d3d3963db54d8c5306e4d7df924a2cb27fa5e938956e88` 和 `1d25803b12a09b5687115de441aa8af0b3a0d32b2a3e4137ee349e727d856d42`。

### 2026-11-29 云手机冷启动耗时分布与独立 Perfetto 对照

证据等级为 `Sample verified`。复核上一节的三组采集，从每次桌面入口的 `ActivityTaskManager: START` 起划分窗口，按 reader 主进程 PID 匹配 `am_proc_start`、`am_proc_bound` 和应用生命周期事件，按 Activity 实例标识匹配创建、恢复及主页显示事件。同一组 HOT 恢复事件与此前的主页实例及 PID 一致。下表取相邻日志的设备时间戳之差，单位为毫秒。

| 冷启动阶段 | 第 1 组 | 第 2 组 | 第 3 组 |
| --- | ---: | ---: | ---: |
| 桌面入口请求至进程启动 | 51 | 74 | 89 |
| 进程启动至进程绑定 | 13 | 12 | 10 |
| 进程绑定至启动页创建回调记录 | 1106 | 1281 | 1168 |
| 启动页创建至恢复 | 129 | 200 | 129 |
| 启动页恢复至主页创建 | 104 | 153 | 144 |
| 主页创建至恢复 | 72 | 53 | 45 |
| 主页恢复至系统显示记录 | 202 | 200 | 205 |

第 2 组和第 1 组的冷启动总耗时相差 296 ms，其中绑定至启动页创建相差 175 ms，约占总差距的 59%。三次从桌面入口请求日志到显示日志的间隔均比 Android 报告的 `TotalTime` 多 6 ms。HOT 组从入口请求到已有主页恢复的间隔依次为 336、90、88 ms，第 1 组与第 3 组的 281 ms 总耗时差中，248 ms 已在主页恢复事件出现前体现。

在同一云手机上额外执行两次冷启动。首次仅采集 `am`、`wm` 跟踪类别及进程信息，Android 报告 1842 ms。文件解码后没有 `ftrace_events` 数据包。第二次显式启用 `ftrace/print`，并从 `android.log` 的 events 缓冲区记录上述生命周期事件。8 秒窗口内获得 9 条匹配过滤条件的结构化记录，按进程和页面匹配到其中 7 条 reader 启动事件。绑定至启动页创建为 1150.070 ms，主页恢复至显示为 181.767 ms，系统显示事件与 `am start -W` 均报告 1799 ms。第二份文件同样缺少 ftrace 切片，无法将绑定至创建之间的耗时归到具体方法、I/O 或调度等待。

本地目录 `cloudphone_startup_event_trace_20261129_213915` 保留第二次采集的 `config.pbtxt`、`launch.txt` 和 `startup.pftrace`。跟踪文件在云手机和采集机上的 SHA-256 均为 `abfdf4c755972220363c4493d061e346491c9ff362ed99587e996294253e2da9`。

### 2026-11-29 云手机绑定至启动页创建期间的主线程 CPU 采样

证据等级为 `Sample verified`。核对同一云手机上安装的 APK 哈希后，连续执行三次冷启动。每次在桌面入口启动前停止 reader 并确认进程消失。用系统事件中的进程 PID 匹配 `am_proc_bound` 和启动页的 `wm_on_create_called`。在设备端读取 `/proc/<pid>/task/<pid>/schedstat` 取得线程组组长的累计运行时间和累计就绪队列等待时间，并读取该线程的 `stat`。每次读取的前后各取一次设备实时时钟。每轮采集 70 个样本，同轮所有样本的进程名、PID 和内核启动时刻一致。

| 轮次 | 冷启动总耗时（ms） | 绑定至启动页创建（ms） | 完全在区间内的样本数 | 首末样本间隔范围（ms） | 运行（ms） | 就绪等待（ms） |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 2192 | 1316.973 | 19 | 1197.060 至 1220.742 | 422.212 | 58.984 |
| 2 | 2154 | 1318.026 | 19 | 1174.593 至 1196.455 | 418.075 | 42.046 |
| 3 | 1957 | 1182.621 | 17 | 1087.221 至 1153.841 | 423.253 | 64.382 |

复算时仅选读取起止时间都在上述两个系统事件之间的行，用末行减首行的调度计数得到运行与等待时间。首末读数实际间隔的下界取末行开始减首行结束，上界取末行结束减首行开始。按该范围计算，三个采样窗口中主线程实际使用 CPU 的比例约为 35% 至 39%。同期按 `stat` 的用户态与内核态 tick 差值交叉核对，设备每秒 100 tick，三组分别得到 420、410、420 ms。每轮均观察到可中断睡眠与不可中断等待状态，主线程重大缺页计数依次增加 13、13、14。离散读数无法将剩余时间分摊给具体 I/O、锁或调用。采样可能影响启动时间，这三次带采样的测量单独报告。

原始文件位于 `cloudphone_leader_cpu_20261129_225546`。按轮次排列的三份 `*-samples.txt` 的 SHA-256 为 `56349a5ac914f88b29c6121cf828f9c0d9e6875710eaa3ed5ef13d1146e66060`、`365bdde182adf201dbbd94f046a1562014df8c0d211d8b5f9b0eb3140791e40c`、`dc9387037f10c383a937bb88c37be828e113807cdeb1055dcbb4d25e39a40425`。

### 2026-11-29 云手机启动窗口内主进程与其他线程的 CPU 用量

证据等级为 `Sample verified`。在同一台 Android 13 云手机核对安装包 SHA-256，使用普通 ADB shell 连续执行三次冷启动。每轮取 70 个样本，按 PID 对齐进程绑定与启动页创建事件，三次主页显示事件的耗时均与 `am start -W` 一致。采样时依次读取主线程的 `/proc/<pid>/task/<pid>/stat`、整个主进程的 `/proc/<pid>/stat`，再读一次主线程。三次读取的内核启动时刻须一致。每条记录仅在起止时间都落入绑定至创建窗口时纳入比较。

| 轮次 | 绑定至创建（ms） | 保留样本数 | 首末读数间隔范围（ms） | 进程 CPU（ms） | 主线程 CPU（ms） | 其他线程合计 CPU（ms） | 首末线程数 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1370.17 | 20 | 1247 至 1269 | 2520 | 410 至 420 | 2100 至 2110 | 16 至 217 |
| 2 | 1161.29 | 16 | 1030 至 1049 | 2300 | 410 | 1890 | 22 至 216 |
| 3 | 1208.31 | 17 | 1064 至 1086 | 2120 | 370 | 1750 | 16 至 210 |

每个 CPU 计数取用户态与内核态 tick 之和，实测每 tick 为 10 ms。以首末进程计数之差计算进程总 CPU，用两端前后夹取的主线程计数计算主线程增量范围，再从进程总量中扣除。表内范围反映读取顺序，数值仍受 tick 精度约束。进程 CPU 可由多个线程同时在多个核上累积。三轮中其他线程合计占进程 CPU 的 82% 至 84%。这些计数不含 reader 的独立子进程，也不能从 CPU 占比推断哪些线程拖慢了首屏。

第二组首个完整样本的进程读数为 1 tick，两侧主线程读数均为 2 tick。该样本仍保存在原始记录中，表中从下一条一致的记录起算。若保留原起点，其他线程合计为 1900 ms，占 80.5%，相比表中结果多 10 ms。三组时间窗口内共 54 次读取主线程 `wchan`，全部返回 `0`，没有可用于识别锁或 I/O 等待的符号。

本地采集目录为 `cloudphone_process_cpu_20261129_230146`，采样器使用 `--process-cpu` 选项。三份 `*-samples.txt` 的 SHA-256 依次为 `8d4ed5a366b305427e9166570b50e0d7681028420f8039e30b69b488327c35ac`、`40888a69e8fc61228d32138e997f3fd253a66742b5febb78f16ade85f5e03270`、`727f512907f121ce13ab6a49c4cc61284f1f7f43253cb54f7f5e20ac7a279658`。

### 2026-11-29 云手机启动阶段各线程的 CPU 计数

证据等级为 `Sample verified`。在同一台云手机、同一 APK 上采集冷启动，按上一节的方法定位 reader 主进程绑定至启动页创建的区间。采集器按线程 ID 和内核启动时刻配对，只取起止时间都落在区间内的完整遍历。相邻两次均能读到同一线程时，取 `schedstat` 的运行时间增量。两端内核线程名相同时按该名称归组，名称变化时单独计数。下文保留系统实际返回的短名称；同名计数可能来自多个线程。

为核实新建线程首次被看到前已消耗的 CPU，在每次遍历开始时先读取进程总 tick，再启动短命的 `cat /proc/self/stat`，取其内核启动时刻作为边界。某线程的启动 tick 严格晚于首轮边界时，将它首次被看到的累计运行时间单列一次，其后的增量仍按相邻采样计算。这个办法不需要将设备实时钟换算成内核启动 tick。较早试采发现该设备的 `/proc/uptime` 和线程启动字段使用不同时间原点，舍弃了基于 uptime 判断线程出生的方法。

| 最终采样轮次 | 冷启动总耗时（ms） | 完整遍历数 | 进程 CPU（ms） | 相邻读数覆盖（ms） | 新线程首次读数（ms） | 合计覆盖 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 2213 | 6 | 1660 | 770.2 | 707.7 | 89.0% |
| 2 | 2097 | 6 | 1980 | 988.7 | 855.4 | 93.1% |
| 3 | 2040 | 6 | 1930 | 923.0 | 880.7 | 93.5% |

分母取首个保留遍历开始至最后一个结束的进程 CPU 差值，精度为 10 ms；覆盖比例只描述这个实际采到的子区间。三轮分别确认 180、198、192 个窗口内新建的线程。它们首次被看到前可能改过名，表中将这部分 CPU 留作未按名称归属。两次遍历之间创建并退出的线程也可能漏采。最终三轮的非主线程中，按两端名称相同的增量排序，`background_thre` 均居首，各轮均为一个贡献线程，分别为 70.5、95.6、106.4 ms。`Jit thread pool` 分别为 41.8、41.5、42.0 ms。另两批各三轮的缓冲采样分别由 `background_thre` 和 `throttle_level_` 居首，九轮合计为六轮和三轮。此处排名仅覆盖可按短名称归属的连续读数；当前数据不能判定哪个线程延迟了主页显示。

原始记录目录依次为 `cloudphone_threads_cpu_20261129_233617`、`cloudphone_threads_cpu_20261129_233950` 和 `cloudphone_threads_cpu_20261129_234236`。仅最后一批含同源启动时刻标记。可用本地 `check_reader_thread_runtime_20261129.py <采集目录>` 复算。最后三份 `*-samples.txt` 的 SHA-256 依次为 `9af21bfadfd9982d22e47b4a9e0a52566cfb195a03f349bb3e9baae5f9fdb855`、`e3b3133e38507cf5aeebe013c337db7eaa8304e6381f21899ad471aafd3629f4` 和 `a2fd56b31d55f74cbea5125bd60a04411bb8a147fe719ce04ea803ad514557b3`。

### 2026-11-29 云手机逐线程采样的冷启动开销

证据等级为 `Sample verified`。在同一台 Android 13 云手机上核对 reader 安装包哈希，保持应用数据，执行四组配对冷启动。每次均先停止 reader，确认旧进程退出，再从相同入口启动并查找新 PID。开组执行上一节的 28 次逐线程遍历，关组跳过遍历。按关开、开关、关开、开关的顺序执行，设备日志中相邻两次主进程启动相隔 14.73 至 15.40 秒。八次均有独立的主进程 PID，`am start -W` 均报告冷启动成功，主页实例的系统显示事件与总耗时逐次吻合。

| 组别 | 顺序 | 关闭采样总耗时（ms） | 开启采样总耗时（ms） | 开减关（ms） | 绑定至启动页创建的差值（ms） |
| --- | --- | ---: | ---: | ---: | ---: |
| 1 | 关、开 | 1839 | 2214 | 375 | 124.434 |
| 2 | 开、关 | 1973 | 2354 | 381 | 156.626 |
| 3 | 关、开 | 1910 | 2167 | 257 | 263.008 |
| 4 | 开、关 | 2034 | 2289 | 255 | 64.589 |

四个配对总耗时差的中位数为 316 ms，各组相对增幅的中位数为 16.4%。从进程绑定到启动页创建回调记录的差值中位数为 140.530 ms。四次开组在该区间内分别有 7、7、8、7 次完整遍历。上一节的线程占比描述开启遍历时的 CPU 分布，关闭遍历时各线程的占比仍未知。四组测量只覆盖这台云手机、这份 APK 和当前采样配置。

采集目录为 `cloudphone_paired_thread_cpu_20261129_235045`，采集器选项为 `--thread-cpu --paired-control`。本地 `check_reader_sampling_overhead_20261129.py <采集目录>` 可复算上述数据。对 8 份原始启动输出、8 份系统日志和 1 份 APK 摘要按文件名排序，各取 SHA-256，以“摘要、两个空格、文件名、LF”的 UTF-8 格式拼接，所得清单 SHA-256 为 `033d5e79c2c9ac49910360b96a59af5adb9fd32b327012fdc106e6f7fe2dcf35`。

### 2026-11-30 云手机冷启动的 shell 与 awk 线程采样开销

证据等级为 `Sample verified`。在同一台 Android 13 云手机上对同一 APK 做了 18 次进程冷启动。六个区组覆盖关、shell、awk 三种条件的全部排列。每次先强停应用并确认进程已退出，再启动并核对新 PID、冷启动状态和系统记录的主界面启动耗时。两种采样方式每次均完成 28 轮线程遍历，每轮间暂停 80 ms；awk 每轮用一个进程批量读取各线程计数。设备侧相邻进程启动间隔为 14.408 至 15.655 秒。

| 组别 | 顺序 | 关（ms） | shell（ms） | awk（ms） | awk 减 shell（ms） | awk 减关（ms） |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 关、shell、awk | 2011 | 2241 | 2164 | −77 | +153 |
| 2 | 关、awk、shell | 1947 | 2140 | 2223 | +83 | +276 |
| 3 | shell、关、awk | 1824 | 2283 | 2064 | −219 | +240 |
| 4 | shell、awk、关 | 2093 | 2266 | 2164 | −102 | +71 |
| 5 | awk、关、shell | 1845 | 2248 | 2218 | −30 | +373 |
| 6 | awk、shell、关 | 1879 | 2236 | 2186 | −50 | +307 |

逐组相减后取中位数，awk 比 shell 快 63.5 ms，六组中五组更快。与关闭采样相比，两种采样方式在六组中均延长冷启动，shell 的配对差中位数为 +293.5 ms，awk 为 +258 ms。用同一校验器重算上一节的四组，仍得到 +316 ms。

从进程绑定到启动页创建回调，只计完整落在区间内的遍历。下表对各次启动分别计算指标，再取六次启动的中位数。覆盖率分母为当次首次完整遍历开始至末次完整遍历结束之间的进程 CPU 增量。“相邻读数”只计连续两轮都读到的同一线程的 CPU 增量；“含新线程”再加上能确认在窗口内出生的线程首次读到的累计 CPU。

| 指标 | shell | awk |
| --- | ---: | ---: |
| 区间内完整遍历次数（范围） | 6 至 8 | 8 至 9 |
| 每次启动的平均遍历耗时（ms，中位数） | 76.96 | 47.12 |
| 首末遍历覆盖时长（ms，中位数） | 1157.69 | 1218.42 |
| 相邻读数的 CPU 覆盖率（中位数） | 59.72% | 63.64% |
| 含新线程的 CPU 覆盖率（中位数） | 92.85% | 95.72% |

六个区组中，awk 的平均遍历耗时均更短，含新线程的覆盖率均更高。两种采样覆盖的实际时间窗不同。此比较限于本设备和 APK 的六个区组，关闭采样组只提供启动耗时基线。

原始目录为 `cloudphone_compare_scanners_cpu_20261130_000540`，采集选项为 `--thread-cpu --compare-scanners`。本地 `check_reader_sampling_overhead_20261129.py --compare-scanners <采集目录>` 可复算。按上一节格式排列 18 份启动输出、18 份系统事件日志与 1 份 APK 摘要，清单 SHA-256 为 `0e0e505bb28e88b817fe1a7de06f9d447625fab9ea12791a2a1f208c092eb03c`。

### 2026-11-30 云手机冷启动中 awk 遍历间隔的对照

证据等级为 `Sample verified`。同一台 Android 13 云手机、同一 APK，比较关闭采样、awk 每轮遍历后暂停 80 ms、awk 每轮遍历后暂停 160 ms。六组覆盖三种条件的全部顺序。18 次均经系统事件核实为新进程冷启动；开启采样的 12 次各完成 28 轮，所有相邻遍历的实测停顿均达到所设时长。设备侧相邻进程启动间隔为 14.066 至 16.072 秒。

| 组别 | 执行顺序 | 关闭时启动耗时（ms） | 间隔 80 ms 时启动耗时（ms） | 间隔 160 ms 时启动耗时（ms） | 160 减 80（ms） |
| --- | --- | ---: | ---: | ---: | ---: |
| 1 | 关、80、160 | 1970 | 2482 | 2107 | −375 |
| 2 | 关、160、80 | 1857 | 2241 | 2121 | −120 |
| 3 | 80、关、160 | 1882 | 2177 | 2164 | −13 |
| 4 | 80、160、关 | 2013 | 2394 | 2286 | −108 |
| 5 | 160、关、80 | 1993 | 2175 | 2048 | −127 |
| 6 | 160、80、关 | 2085 | 2082 | 2118 | +36 |

冷启动总耗时逐组配对，160 ms 比 80 ms 快 114 ms（中位数），第六组慢 36 ms。相对同组关闭采样，80 ms 和 160 ms 的额外耗时中位数分别为 338 ms 和 200.5 ms。

| 进程绑定至启动页创建回调之间的指标 | 80 ms | 160 ms |
| --- | ---: | ---: |
| 完整遍历次数（范围） | 8 至 9 | 5 至 6 |
| 当次平均遍历耗时（中位数，ms） | 46.07 | 47.89 |
| 首次完整遍历开始至末次结束的时长（中位数，ms） | 1215.47 | 1088.57 |
| 上述时长占绑定至创建阶段的比例（中位数） | 90.95% | 85.33% |
| 相邻两轮读到的同一线程 CPU 增量占比（中位数） | 68.18% | 60.74% |
| 加入窗口内新生线程首次读数后的 CPU 占比（中位数） | 95.81% | 95.26% |

两个 CPU 占比均以各次首末完整遍历之间的进程 CPU 增量为分母。按区组直接相减，间隔加倍后，相邻读数的占比在六组均下降，降幅中位数为 7.29 个百分点；计入新线程首次读数后的占比在五组下降、一组上升，差值中位数为 −0.63 个百分点。新线程的首次读数能补计此前消耗的 CPU，但该读数无法确定这段 CPU 在两次遍历间的时间分布。结论限于本次单设备、六组冷启动。

本地原始目录为 `cloudphone_compare_pauses_cpu_20261130_001738`。采集器选项为 `--thread-cpu --compare-pauses`，校验器为 `check_reader_sampling_overhead_20261129.py --compare-pauses <采集目录>`。按前述方法排列 18 份启动输出、18 份系统日志和 1 份 APK 摘要，清单 SHA-256 为 `220359be31c917804434871d03fd3b9d3c4e4e63820bf8d4a6849611e7f52cb1`。

### 2026-11-30 线程采样间隔影响的冷启动阶段

复用上两节同一台云手机上已采集的 36 次进程冷启动。每次按进程 PID 匹配绑定、启动页和主界面创建事件，再按主界面标识匹配系统启动耗时事件。创建时刻取系统记录的 `wm_on_create_called`。下表列出同组 160 ms 与 80 ms 两次启动的耗时差，单位为 ms，负值表示 160 ms 组更快。

| 组别 | 进程启动至绑定 | 绑定至启动页创建 | 启动页至主界面创建 | 主界面创建至启动耗时事件 | 总耗时与事件跨度的差额变化 | 总耗时差 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | −0.945 | −40.449 | −33.858 | −384.263 | +84.515 | −375 |
| 2 | +3.508 | −27.604 | −156.464 | +68.645 | −8.085 | −120 |
| 3 | +76.966 | +18.396 | −271.195 | +107.380 | +55.453 | −13 |
| 4 | +27.865 | −186.660 | −49.529 | +99.204 | +1.120 | −108 |
| 5 | −50.013 | −34.864 | −40.731 | −0.185 | −1.207 | −127 |
| 6 | +1.320 | −27.897 | +29.475 | −36.346 | +69.448 | +36 |

从进程绑定到主界面创建，160 ms 相比 80 ms 在前五组分别缩短 74.307、184.068、252.799、236.189、75.595 ms，第六组延长 1.578 ms。配对差中位数为 −129.832 ms。主界面创建之后到启动耗时事件，六组各有三组缩短和延长，其中第一组缩短 384.263 ms，第三组延长 107.380 ms。逐次计算的差额等于 `TotalTime` 减进程启动至启动耗时事件的日志跨度，无法定位到具体步骤。表中每行的四段事件差与差额变化之和等于该组总耗时差。各阶段的中位数不能相加推算总耗时差的中位数。

用每批自己的关闭采样组对照，80 ms 采样在两批共 12 个区组中都延长了进程绑定至主界面创建的时间。采样器对照批次的六组配对差中位数为 +294.451 ms，间隔对照批次为 +181.6945 ms。两者均由原始事件直接计算。这些系统事件能定位到启动阶段，各线程或函数对耗时的贡献仍未知。

复算时，在上两节各自的校验命令中加 `--phase-breakdown`。两批各 37 份原始文件的清单摘要均与上两节一致。另用 PowerShell 按应用名称和主界面事件从原始日志提取十进制时间戳，逐组核对了绑定至主界面创建的三项配对比较。

### 2026-11-30 进程绑定和主界面创建时的主线程调度计数

在同一台 Android 13 云手机上新增 18 次 reader 进程冷启动。六组覆盖关闭全线程遍历、awk 每轮暂停 80 ms、awk 每轮暂停 160 ms 的所有顺序。三种条件都开启同一事件观察器。设备端在启动前监听系统事件，收到 reader 进程绑定和主界面创建事件后，各读取一次该进程线程组组长的 `schedstat`。每次启动均确认内核已开启调度统计，匹配两条独立保存的系统事件时间戳、同一 PID 和线程出生 tick，并检查计数单调性。在有全线程采样的轮次，还用同一线程在前后遍历中的累计运行时间交叉核对。

下表每格为同组 160 ms 减 80 ms 的差值，单位为 ms。绑定至主界面创建取两条系统事件的时间差，主线程 CPU 和就绪队列等待取两次内核计数之差。

| 组别 | 绑定至主界面创建 | 主线程 CPU | 主线程就绪队列等待 | 冷启动总耗时 |
| --- | ---: | ---: | ---: | ---: |
| 1 | −254.415 | +60.468 | −47.877 | −120 |
| 2 | −81.240 | −10.690 | −38.416 | −33 |
| 3 | −269.338 | +66.745 | −49.774 | −135 |
| 4 | −191.349 | +90.122 | −13.590 | −168 |
| 5 | −116.141 | +28.523 | +10.975 | +60 |
| 6 | −43.980 | −16.420 | +6.665 | −120 |
| 配对中位数 | −153.745 | +44.495 | −26.003 | −120 |

关闭遍历、80 ms、160 ms 三组的主线程 CPU 中位数分别为 633.0、621.4、656.1 ms，就绪队列等待中位数为 99.0、118.2、104.5 ms。与同组关闭遍历相比，80 ms 条件下绑定至主界面创建在六组都更慢，配对差中位数为 +200.7 ms。改用 160 ms 后，这段时间在六组都缩短，但第五、第六组主线程就绪等待增加。单靠实测的主线程就绪等待无法解释六组共同的加快趋势。

从事件时间戳到读数完成，绑定端延迟 18.5 至 82.2 ms，主界面端延迟 20.9 至 56.7 ms。各组均含观察器开销，计数窗口也相对事件窗口后移。就绪队列只计线程可运行时等待 CPU 的时间。此实验无法区分锁、I/O 或其他线程的贡献。

本地采集目录为 `cloudphone_leader_at_events_cpu_20261130_003831`，采集选项为 `--thread-cpu --compare-pauses --event-leader`。用 `check_reader_sampling_overhead_20261129.py --compare-pauses --event-leader <采集目录>` 可复算。按前述方法排列的 37 份原始文件清单 SHA-256 为 `23d5f2a2b1aa5ee711159c5f689462867f998e0e0c786de4e3c8ce7b1f1f5758`。

### 2026-11-30 冷启动期间 reader 非主线程的 CPU 用量

在同一台 Android 13 云手机上新增 18 次进程冷启动。每组三次分别关闭全线程遍历、按 80 ms 间隔遍历、按 160 ms 间隔遍历，六组覆盖全部顺序。每次在收到进程绑定和主界面创建事件后都读取 reader 进程累计用户态、内核态 CPU tick，在该读数前后各读取一次主线程累计运行时间。进程 CPU 增量减去主线程 CPU 增量，得到实际两次读数之间 reader 其余线程合计使用的 CPU 时间。采样器自身运行在另一个进程。三组均保留事件观察器。

设备的一个 tick 为 10 ms。下表的估计取前后两次主线程读数的中点，范围用两个端点的最宽组合，再按用户态和内核态 tick 的截断为每次启动的进程增量预留 ±20 ms。逐组相减时组合两次启动的上下界。该范围只描述计数精度和读取先后，无法覆盖重复冷启动之间的负载波动。绑定事件到读完延迟为 16.6 至 61.3 ms，主界面事件到读完延迟为 16.7 至 126.2 ms。

| 组别 | 绑定至主界面创建耗时差（ms） | 非主线程 CPU 差估计（ms） | 计数与读取顺序允许的 CPU 差范围（ms） | 冷启动总耗时差（ms） |
| --- | ---: | ---: | ---: | ---: |
| 1 | −83.3 | +23.9 | −17.4 至 +65.1 | −13 |
| 2 | −78.1 | +72.6 | +32.6 至 +112.7 | −8 |
| 3 | +111.4 | −252.9 | −293.4 至 −212.4 | −4 |
| 4 | −95.8 | −50.4 | −90.4 至 −10.3 | +26 |
| 5 | −86.9 | −18.6 | −59.7 至 +22.5 | −54 |
| 6 | −99.8 | −137.0 | −178.4 至 −95.6 | −37 |

表内均为 160 ms 减 80 ms，范围向外取一位小数。非主线程 CPU 的配对中位数估计为 −34.5 ms，允许范围为 −75.1 至 +6.1 ms。第二组启动阶段缩短、非主线程 CPU 增加，第三组则是阶段延长、非主线程 CPU 减少。冷启动总耗时在五组缩短，本批配对中位数为 −10.5 ms，上批为 −120 ms。两批均来自同一台设备，观察器配置和采集时段不同。

按实际计数窗口的经过时间归一化，关闭遍历、80 ms、160 ms 三种条件下，reader 非主线程平均占用的 CPU 核数估计中位数分别为 1.91、1.75 和 1.75。该指标按累计 CPU 毫秒除以经过毫秒计算，可超过 1。160 ms 相比 80 ms 的配对中位数估计为 +0.024 核，结合计数精度与读取时间范围为 −0.047 至 +0.102 核（四舍五入）。这些汇总计数无法分辨云机其他进程竞争、reader 线程间等待或具体任务的贡献。

本地原始目录为 `cloudphone_process_at_events_cpu_20261130_004725`，采集和校验均在上一节命令上追加 `--event-cpu`。六个损坏样本覆盖进程身份、出生 tick、CPU 计数及主线程读数边界，均被校验器拒绝。按前述格式归并 37 份原始文件，清单 SHA-256 为 `ad15ae234cbd8a3e3b3ffd7fc17ae5dc4b175bd2c4c1f10c3214c6dc4986a9dd`。

### 2026-11-30 云手机冷启动时 awk 遍历线程的 CPU 开销

同一台 Android 13 云手机、同一 APK，新增六组共 18 次进程冷启动。每组比较关闭遍历、每轮后暂停 80 ms、每轮后暂停 160 ms，覆盖三种条件的全部排列。每次启用遍历时运行 28 个独立的 awk 进程，各自在遍历 reader 线程前后读取自己的 `/proc/self/schedstat`。336 轮遍历全部配对成功，两个间隔下各有 3 轮运行时间计数的增量为零，照实保留。读数包括遍历主体内已由内核记账的 CPU，用量不覆盖启动 awk、shell 展开目录或遍历结束后的输出刷新。

用进程绑定和主界面创建的系统事件限定窗口。完全落在窗口内的遍历计入上下界，跨边界的遍历仅计入上界。下表的 CPU 节省量为 80 ms 减 160 ms，范围包含边界遍历的不确定性，向外保留一位小数。冷启动耗时差为 160 ms 减 80 ms，负值表示缩短。

| 组别 | 80 ms 完整遍历次数 | 160 ms 完整遍历次数 | 窗口内节省的遍历 CPU（ms） | 冷启动耗时差（ms） |
| --- | ---: | ---: | ---: | ---: |
| 1 | 10 | 9 | 17.2 至 35.7 | +191 |
| 2 | 11 | 6 | 44.2 至 63.4 | −98 |
| 3 | 12 | 8 | 12.2 至 12.3 | −172 |
| 4 | 10 | 7 | 47.9 至 59.7 | −196 |
| 5 | 12 | 7 | 47.4 至 67.1 | −166 |
| 6 | 9 | 7 | 22.1 至 22.2 | +199 |

六组中，160 ms 在该窗口内均减少了遍历 CPU，配对中位数的边界范围为 33.17 至 47.62 ms（向外保留两位小数）。就整个 28 轮序列看，160 ms 组在五组使用了更多遍历 CPU，配对差中位数为 +44.90 ms。两种间隔的序列覆盖启动后不同的时段。六组冷启动有四组缩短，配对中位数为 −132 ms；第一、第六组在窗口内省下遍历 CPU 的同时，冷启动分别延长 191 和 199 ms。该样本不足以把 reader 启动耗时的变化归因于采样器的 CPU 用量。

本地采集目录为 `cloudphone_compare_pauses_awk_cpu_cpu_20261130_010736`。采集选项为 `--thread-cpu --compare-pauses --scanner-cpu`，校验器选项为 `--compare-pauses --scanner-cpu --phase-breakdown`。用 PowerShell 对原始计数单独求和，复现了六组各 28 轮的 CPU 差。按前述格式归并 37 份原始文件，清单 SHA-256 为 `7ed7d123d30e697145732fc7ef107e514e1f3d476d33bbcb4b7ea0b1df5472b3`。

### 2026-11-30 启动完成后停止云手机线程采样

在同一台 Android 13 云手机上新增四组配对冷启动，固定模式和自动停止模式的先后顺序逐组对调。两种模式都用 awk 遍历 reader 线程，每轮后暂停 160 ms。设备端在 `am start -W` 成功返回后写入完成标记。自动停止模式在下一轮遍历前检查标记，保留已经开始的一轮，最多采 28 轮。逐次核对系统主界面启动事件、命令完成标记和采样报告的设备时钟顺序。

| 组别 | 自动停止轮数 | 固定模式在完成信号后新开的轮数 | 固定 28 轮的遍历 CPU（ms） | 自动停止的遍历 CPU（ms） | 自动停止减固定的冷启动耗时（ms） |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 9 | 20 | 531.131 | 99.176 | +114 |
| 2 | 9 | 20 | 512.909 | 105.437 | −76 |
| 3 | 8 | 19 | 493.949 | 109.213 | −71 |
| 4 | 9 | 20 | 506.401 | 111.207 | +209 |

自动停止在四次运行中均由启动完成信号触发，信号后新开的遍历均为零。全程 awk 遍历主体的 CPU 用量逐组均减少，配对节省中位数为 401.333 ms。完成信号至设备端报告时间戳的间隔由固定模式的 4.96 至 5.36 秒降至 0.22 至 0.29 秒。应用冷启动耗时两组缩短、两组延长。

把四次固定模式的原始记录分别截在各自完成信号前最后一个已开始的遍历，保留 8、8、9、8 轮。用同一运行截断前后的数据复算，进程绑定至启动页创建的 CPU 覆盖率、完整遍历数和首末遍历跨度完全相等，绑定至主界面创建的遍历 CPU 上下界也完全相等。实际自动停止的四次启动在绑定至启动页创建间有 4 至 6 轮完整遍历，含新生线程的 CPU 覆盖率为 94.88% 至 96.05%，限于各自首末完整遍历间的进程 CPU。

本地采集器的日常单次命令为 `reader_leader_cpu_sample_20261129.py --serial <设备> --thread-cpu --stop-at-launch`。另在云手机运行一次该命令，未启用 awk 自身计时，9 轮后按信号停止，离线校验通过。配对目录为 `cloudphone_compare_stop_awk_cpu_cpu_20261130_012633`，校验器选项为 `--compare-stop --scanner-cpu`，17 份原始文件的清单 SHA-256 为 `1a84de592e0e382dd28694eaf12d54c705a3f277200c98856188a32f5e52a7ee`。单次目录为 `cloudphone_stop_at_launch_cpu_20261130_013148`，校验选项为 `--stop-at-launch`，3 份原始文件的清单 SHA-256 为 `4f6043076b52291f49532aac1c677b6a560881bbd493beb5c8a3388839070e05`。

### 2026-11-30 启动页创建至主界面创建期间的线程 CPU

复用同一台云手机上两批未开启额外事件观察器或 awk 自计时的记录，取其中全部 12 次采用 80 ms 间隔的 awk 冷启动。按进程 PID 匹配启动页和主界面的 `wm_on_create_called`，核对主界面标识及系统启动耗时。每次有 2 至 3 轮遍历完整落在两个创建事件之间。相邻遍历中，线程 ID、出生 tick 及短名称均相同时，才把 CPU 增量记到该非主线程名称；改名线程和新线程首次读数不参加名称排名。

| 80 ms 采样批次（各 6 次） | 阶段耗时中位数 | 首末完整遍历覆盖阶段时长的中位数 | `NovelAsyncLayou` 在可归名非主线程中排第一的次数 |
| --- | ---: | ---: | ---: |
| 采样器对照 | 450.9 ms | 52.5% | 5/6 |
| 采样间隔对照 | 502.2 ms | 58.8% | 6/6 |

12 次启动中，短名 `NovelAsyncLayou` 每次均只有一个线程身份贡献了可配对的 CPU 增量。该线程在窗口内的增量为 35.3 至 133.1 ms，中位数为 86.5 ms；它占各次首末遍历之间进程 CPU 增量的比例中位数为 17.5%。唯一例外是采样器对照的第六组，`Thread-90` 以 74.5 ms 居首，`NovelAsyncLayou` 为 35.3 ms。合并 12 次，首末遍历覆盖阶段时长的比例中位数为 55.5%，范围为 45.1% 至 75.0%。计入能确认在窗口内出生的新线程首次读数后，可核对的线程 CPU 占该窗口进程 CPU 的比例中位数为 84.3%。这些读数能辨认阶段内反复活跃的线程，无法判断主界面创建是否等待该线程。

另用上节 160 ms 停止策略对照的 8 次启动检查采样密度，只有 2 次留下足够配对的完整遍历，两次均为 `NovelAsyncLayou` 居首。其余 6 次各有 0 或 1 轮，无法从相邻读数计算线程增量。

本地分析器 `check_reader_thread_runtime_20261129.py <目录> --splash-main <试次标签...>` 可输出各次遍历数、时间覆盖、短名称排名及不同线程身份数。两批 80 ms 数据分别使用 `cloudphone_compare_scanners_cpu_20261130_000540` 的 `1-awk` 至 `6-awk`、`cloudphone_compare_pauses_cpu_20261130_001738` 的 `1-awk80` 至 `6-awk80`。160 ms 对照为 `cloudphone_compare_stop_awk_cpu_cpu_20261130_012633` 的全部 8 次。三批原始文件清单均已按前文摘要复核。

### 2026-11-30 主界面布局预加载线程与缓存未命中路径

使用与云手机实际安装包 SHA-256 完全一致的 APK（`2aebb1e98f96f8f4f66e136c435a6b93b6576d849f836d3d6e2028e44cacb36b`）。上节采样中的内核线程短名 `NovelAsyncLayou` 与客户端创建的线程名前 15 个字符一致。`classes3.dex` 中，`NovelAsyncLayoutInflater.c` 将 `NovelAsyncLayoutInflater-` 和整数拼成线程名，构造工作线程并调用 `Thread.start`。工作线程的 `run` 从 `ArrayBlockingQueue.take` 取任务，在一条执行路径上调用 Android 的 `LayoutInflater.inflate` 并向回调传入 View。这把观察到的短名称对应到后台布局预加载实现，样本中的各个整数后缀仍未知。

在 `classes8.dex`，`MainFragmentActivity.onCreate` 先调用 `V4(ViewGroup)`，再把返回的 View 交给 `setContentView`。`V4` 的两个布局资源分支都进入 `asyncinflate.w.d`。该方法可直接走同步构建，也可进入预加载管理器 `z.e`。`z.n` 按资源 ID 检查缓存并读取 View 列表，键不存在或列表无可用项时可以返回空；调用方有通过 `z.j` 在当前线程构建布局的路径。在这条回退路径中，客户端可以先移除匹配的排队任务，再调用 `LayoutInflater.inflate`。因此此实现允许主界面在没有现成 View 时继续创建。工作线程的 `take` 等待队列来任务，不能作为主界面在等工作线程的证据。

运行核对使用同一台云手机。一次正常冷启动耗时 1993 ms，按本次 PID 与启动时间筛出的 main 日志有 1922 行，其中未找到预加载管理器标签或缓存命中标记。另一次通过 Android 自带的启动 profiler 以 2 ms 间隔请求采样，达到主界面，停止 profiler 后文件为 0 字节。两次均未取得可判定这次布局是否命中缓存的运行记录，86.5 ms 仍是上节线程 CPU 的中位数。

本地可运行 `check_reader_layout_preload.py <云手机同哈希APK>`，用只读 DEX 解码器复核 12 个方法中的 23 个指令操作数。关键 DEX 文件内偏移为：工作线程取队列 `0x59dda8` 与构建 View `0x59df14`，主界面取得根视图 `0x42b3d6` 与安装视图 `0x42b3de`，预加载管理器读取缓存 `0x5a2a3e` 与回退方法构建 View `0x5a2464`。同版本码但不同 SHA-256 的归档 APK 已通过反例校验。

### 2026-11-30 主界面根布局的预加载配置与云手机实测

沿用上节与云手机 SHA-256 一致的 APK。`MainFragmentActivity.V4` 选用的布局为 `0x7f050096`（`layout/d3`）和 `0x7f050098`（`layout/d5`）。两者各有默认和 v22 资源。两份 d3 的根都是 `ActiveFrameLayout`（控件 ID `0x7f110239`），两份 d5 的根都是 `MainPageDrawerLayout`（`0x7f111453`）。d5 内部也含有 d3 所用的 ActiveFrameLayout，判别时须看 `android:id/content` 的直接子节点。

在 `classes3.dex` 中，`wg2.d` 的两种配置初始化方法 O 和 P 都为选中的根资源创建带有 `MainFragmentActivity` 描述的 `PreloadViewInfo`，并按资源 ID 存入映射。O 在 L 成立时选 d5，否则选 d3；P 要求 Q 和 L 均成立才选 d5。L 检查左滑手势和个人页侧边栏开关。主界面自身的 `I1` 还检查 `SingleTabSwipeStyleV715`，因此最终显示 d5 并不足以反推预加载配置也选了 d5。静态分派路径中，`asyncinflate.z.m` 遍历模块返回的预加载条目，满足条件时通过 `z.o` 调用 `NovelAsyncLayoutInflater.d`，后者将请求交给工作线程的队列提交方法。该方法有 `ArrayBlockingQueue.offer` 和 `put` 调用点。

一次探索性冷启动为 1803 ms，主界面内容区的直接子节点为 d5 对应的根控件。在独立启动的新 PID 上又做两次正式复测（1889、2030 ms），均由 `am start -W` 确认为 COLD；系统视图树的直接子节点均为 `MainPageDrawerLayout`，控件 ID 均为 `0x7f111453`。一次早期采集在页面切换时未能唯一匹配内容区，未计入正式两次；复测工具在有限时间内重读同一 PID 的主界面树。两次均可确认显示了 d5，缓存命中与同步回退生成相同类型的根控件，仍需独立的分支执行记录来区分。

本地 `check_reader_layout_preload.py <APK>` 已扩展到核对四份二进制 XML 与相关 DEX 操作数。`observe_reader_layout_root.py --serial <设备>` 保存两次正式复测的启动结果和最小视图树摘录。该记录为 `reader_main_layout_root_20261130_030133_855920.json`，SHA-256 为 `2fa620466b2712852597a1311d66fe2649147e3ca069a230544cdff935d1b7bf`。另用这两行实测根节点构造 d3 对照和错误 PID、控件 ID、层级反例，识别结果均符合预期。

### 2026-11-30 主界面布局缓存来源的上报与日志可见性

继续使用上节同哈希的云手机 APK。在 `classes3.dex` 中，预加载配置的描述字段进入 `PreloadViewInfo.mDesc`。结果回调的一个实现 `wg2.l.c` 在 View 和预加载条目均非空时向后台线程提交任务。`wg2.l.j` 从该条目取描述作 `layout_name`，把两个布尔参数分别作为 `from_cache` 和 `fallback`，以事件名 `async_view_cache_info` 调用 `ReportManager.onReport`。前文两种主界面根布局使用相同的描述 `MainFragmentActivity`，底栏等条目的描述另有后缀。只有把根布局对应的上报记录与同一次启动的视图树配对，才能用这些字段判定该次 d5 的来源。

上报调用位于 DEX 文件内偏移 `0x81b32c`。随后 `0x81b332` 读取私有静态 final 布尔字段 `wg2.l.e`，条件分支控制是否输出包含 `fromCache` 和 `fallback` 的调试日志。DEX 没有为这个类编码显式静态初值，在该类全部方法中也未找到对该字段的直接写入，因而该调试输出默认关闭。调用上报接口和日志可见性是两项独立观测；此处也未验证上报是否被后端接收。

探索性启动期间执行过清理默认 logcat 缓冲区的命令，清理和启动并行，该次日志排除。两次正式复测均先记录设备时间，以新 PID 过滤 main、system、events 缓冲区。在确认内容区根节点后再观察 5 秒。两次均为 COLD，耗时分别为 1913、1984 ms，根节点均为 d5。两个窗口分别得到 5255、5208 行，均含该 PID 的启动页和主界面创建事件各一条，未发现上述事件名或缓存调试字段。两次缓存来源均未知。当前 shell 读取应用私有首选项被拒绝，设备上的生效开关也未直接读出。

本地 `check_reader_layout_preload.py` 核对了描述字段、上报与调试日志调用点及布尔字段的初始化。用 `observe_reader_layout_root.py --serial <设备> --cache-log` 可重复两次观测。事件标记正例及缺少、重复生命周期事件的反例通过。复测摘要 `reader_main_layout_cache_log_20261130_041543_789834.json` 的 SHA-256 为 `0fb254847036369613eb3f6d7333514b4ffe6c075808b0b74ccbb00be63aff21`。

### 2026-11-30 主布局缓存回调的三个结果

证据等级为 `Static only`。在上节云手机同哈希 APK 中，`classes3.dex` 的管理器 `z.e` 把最后两个布尔值放入 v16 和 v17。核对后台任务构造与读取参数的顺序后，二者分别写入 `from_cache` 和 `fallback`。正常返回路径如下。

| 管理器内的路径 | from_cache | fallback | 回调指令的 DEX 文件偏移 |
| --- | --- | --- | --- |
| 查缓存返回非空 View | true | false | `0x5a2c9c` |
| 查缓存返回空，调用 `z.j` 构建 View | false | false | `0x5a2c9c` |
| 前置条件跳过缓存查询，在当前线程构建 View | false | true | `0x5a2f36` |

另有一条外层同步入口。开关使 `w.d` 调用 `w.f` 时，该分支直接返回构建结果，绕过 `z.e` 的两个回调点。`w.d` 还为调用阶段的异常准备了直接调用系统 inflater 的处理分支。补充上节的上报条件，`wg2.l.c` 对传入的 View 执行非空检查，只有模块对象和预加载条目也都非空才提交后台任务。可用 [APK 校验器](../platforms/bytedance/tomato/python/check_reader_layout_paths.py) 复算关键寄存器、分支和字段。

### 2026-11-30 云手机阅读布局后台预加载的类型转换异常

证据等级为 `Sample verified`。在同一安装上执行两次普通冷启动，两次各有一个新的主进程，主页内容区的直接子视图均对应 d5。Android 报告的耗时分别为 1961 和 1972 ms。每次都在该进程的一个非主线程上匹配到一条异常链。外层布局为 `ani` 第 9 行的 `ReaderViewLayout`，栈中出现后台工作线程 `NovelAsyncLayoutInflater$d.run`。嵌套布局为 `arp` 第 65 行，最内层异常为 `ClassCastException`。栈顶的 `KmpReaderSearchStatusView` 构造函数收到类型为 `com.dragon.read.asyncinflate.z$a` 的上下文，将其转换为 `ReaderActivity` 时失败。

同哈希 APK 的两个默认布局资源在上述行号声明了对应控件。`classes7.dex` 中该控件三参数构造函数在 `0x5e839e` 对上下文执行 `check-cast ReaderActivity`，随后把结果存入控件字段。该错误发生在阅读页布局的预加载过程中。两次都已显示主页，d5 根布局的缓存来源、后来打开阅读页的行为，以及这次失败带来的耗时均待验证。

复测使用本地脚本 `observe_reader_layout_root.py --serial <设备> --cache-log`。两次 PID 范围内的窗口分别包含 5176、5267 行，各有一条启动页和一条主页创建事件。匹配器保留同一进程、同一工作线程、顺序匹配的五行异常摘录。对两组摘录分别验证了删除栈顶、反转顺序、把原因行换到主线程和选择其他 PID 四种反例。私有复测记录 `reader_main_layout_cache_log_20261130_045003_681601.json` 的 SHA-256 为 `9536a5705cb26d949348bfe645b223744e7763adaaeab96a772249f43db9ce62`。另一次启用 5 ms Android 方法采样的冷启动耗时 1857 ms，亦到达 d5，停止后采样文件为 0 字节。

### 2026-11-30 从书城打开文字阅读页后的实测

证据等级为 `Sample verified`。在上节同一台云手机、同一安装包上，分别从正常书城界面点开《风流仙医》和《请活到天明时分》。每组都先停止应用并确认旧主进程已退出，再从桌面入口冷启动。在点击书名之前，两组各已记录到一条上节所述的后台类型转换异常。两次均从 d5 主页直接进入 `ReaderActivity`。每次阅读页的创建、恢复事件具有相同的 Activity 实例标识，从主页到最后一次复查的主进程 PID 均保持一致。

| 书籍 | 桌面入口至主页耗时 | 阅读页首次可见内容 | 左滑后及随后复查 |
| --- | ---: | --- | --- |
| 风流仙医 | 1999 ms | 书籍介绍，提示“左滑开始阅读” | 两次均显示版本提示 |
| 请活到天明时分 | 1986 ms | 书籍介绍，提示“左滑开始阅读” | 两次均显示版本提示 |

两次阅读页视图树都包含可见的 `ReaderViewLayout`，以及已创建、处于 GONE 状态的 `KmpReaderSearchStatusView`。按屏幕提示左滑后，通过 Android 无障碍节点读到 `com.dragon.read:id/d8u` 的文字“当前版本不安全，请到正规应用市场下载”。首次读取后再等待 4 秒复查，两次读到的状态相同。正文显示及翻页未得到验证。预加载失败先于打开书籍，当前观测没有确定版本提示的触发原因。结果限于本机上节所述的重签名样本。

可用私有采集脚本 `observe_reader_open.py <书城当前可见书名>` 重复该操作。脚本核对安装包哈希，等待原主进程中的后台异常链，再点击唯一匹配的书名，通过阅读页 PID、生命周期、视图树和界面文字记录结果。较早的探索点击进入有声播放页，一次固定等待 2 秒的试采也在点击前中止，均已排除。两份正式记录按表中顺序是 `reader_open_20261130_060544_643733.json`（SHA-256 `993e3fa0a06f63a6e3b2fec1374bec205a88b7af3cf90ae83f537faf6c3af889`）和 `reader_open_20261130_060642_890768.json`（SHA-256 `4c121ebb6a8e81c4c22d8af2d4d9e48c048e4bcbd23e2381d3db68920a3af743`）。

### 2026-11-30 在线书显示版本提示后的同进程本地 TXT 翻页对照

证据等级为 `Sample verified`。使用上节同一台云手机和同哈希安装包，写入一份自制 UTF-8 TXT，含 150 行编号正文。本机和设备上的文件 SHA-256 均为 `531493eeb21dbbd3673a184ea62b40515029ecdbc8e48c230d73d28cc1973366`。从 Android 的“下载”文件列表点开该文件，选择番茄免费小说并点“仅此一次”。工具栏显示本地书名和“已加书架”。早先尝试直接以 content URI 从 shell 启动应用后，观察到前台是桌面，该尝试排除。

第一次对照中，在同一主进程的 `ReaderActivity` 依次观察第 1、2、3、2、1 页。前三页正文的首个完整编号分别为 001、007、013。按 1080 × 2340 屏幕的矩形 `(0,160)-(1080,2120)` 取 RGB 像素，前三页摘要各不相同，两次退页的像素各自与前次到达该页一致。采集时该 PID 的现存日志中没有匹配的后台类型转换异常链。

第二次先从书城冷启动打开《风流仙医》。点击书名前采到了上节所述的一条后台类型转换异常链，书籍介绍页左滑后两次观察到版本提示。保持该主进程，从系统文件列表重新打开同一份本地 TXT。每次截屏都核对前台 Activity 和 PID，五张截图均来自在线书显示提示时的同一进程。重复上述翻页顺序，两轮的五个正文区域逐一按 RGB 像素核对相等。该进程能在出现预加载异常和在线书版本提示之后显示并翻动本地正文。在线书版本提示的触发条件仍未确定。

两轮截图保存在本地目录 `reader_txt_20261130_154044_338933` 及其 `after_online` 子目录，两个 `pages.json` 的 SHA-256 依次为 `62524d72189145e0ae3ad92f00fcb9cdb7fd434a326266065507519565800da8` 和 `fe1232adb8e14b032a2496972d80cded3fc29d83896d33519a86f311986e34ac`。后者包含配对的在线启动记录摘要 `5f1ede6a7a0876c6248569d81ef77f35bc7c4731f319a62211c3821cf04b3e70`。

### 2026-11-30 在线阅读页左滑前后的版本提示与日志时间窗

证据等级为 `Sample verified`。云手机仍运行前文同哈希 APK。两次正式复测分别从书城打开《风流仙医》和《请活到天明时分》。在已核实的介绍页静置 10 秒，重读无障碍节点，仍显示“左滑开始阅读”。两次从开始静置至发出滑动命令前的设备时间差分别为 13737、13494 ms，包含界面检查耗时。每次都在同一 PID 的 `ReaderActivity` 核对左滑前后的视图树和页面状态。

两组左滑前均有两个 ID 为 `app:id/d8u` 的 `ScaleTextView`，宽高均为零。左滑后，这两项的视图标识和零尺寸保持，视图树中多出一个同 ID、尺寸为 666 × 52 的控件。无障碍节点显示“当前版本不安全，请到正规应用市场下载”，屏幕边界为 `[207,1186][873,1238]`，尺寸与新增项一致。再次读取时提示仍在。两次快照界定了提示可见的阶段，未测量内部错误产生的时刻。

从发出滑动命令前至首次读到提示后，两个设备时间窗分别为 5247、5234 ms，其中有 16、8 行 E 级日志。两次均匹配到域名解析异常 `UnknownHostException`，分别比滑动前的时间点晚 777、3305 ms。另一次《请活到天明时分》的停留对照中，该异常出现在左滑前 2543 ms，介绍页在左滑前复查时仍可见。更早一次《风流仙医》的滑动窗口取得 146 行应用日志（含 14 行 E 级），没有匹配到该异常，也显示了相同提示。采集来自该 PID 的 main、system 和 crash 缓冲区。所用筛选条件未识别出与章节加载对应的明确状态码，这些记录无法确定版本提示的触发原因。

私有采集命令为 `observe_reader_open.py <书名> --log-windows --hold-cover`。两份正式复测记录为 `reader_open_20261130_161150_805213.json` 和 `reader_open_20261130_161407_377270.json`，SHA-256 分别为 `57289670d2dd0b568f682458c3e369bc2dcf391b487c7f06fb75416974e9b2d3` 和 `bd8ba4483a1b3e32639954b79cafc9e87ad83bd4f500bd1e3893b2f9b7badd60`。两份较早的对照记录摘要依次为 `d105cd4a80318e436c75f0c3eb3fb5068280fac4622f19f014d89bedcda70692`（解析异常早于左滑）和 `e49cd2ad9cf001dfcc77c402706df052310395821bf95d0dcf90f0e961ee926e`（滑动窗未匹配到解析异常）。[离线校验器](../platforms/bytedance/tomato/python/check_reader_warning_observation.py) 复核正式采集中的进程、两次介绍页状态、提示文字、控件尺寸与窗口边界。已验证两份正例以及修改 PID、页面状态、尺寸、标识或时间的 8 个反例。

### 2026-11-30 官网 Android 下载与云手机、归档样本的签名证书比对

证据等级为 `Sample verified`。番茄小说网首页引用的 `Home.608a201c.js` 中，下载弹窗的二维码为 512 × 512 PNG。解码结果为 `https://ugurl.cn/Vnm7`。以 Android 浏览器标识请求该链接，经两次 HTTPS 跳转取得 `application/vnd.android.package-archive` 文件，最终主机为 `lf9-apk.ugapk.cn`。脚本和二维码 PNG 的 SHA-256 分别为 `e19fe4b0ede8c51be21fea13987425b4d69a4a5d2aa11a3ba01703f0dea0e2f4` 与 `4f27c69e13cf8f6d0da01e83c0de9e04fe400e4232fba8a254161941556a3311`。短链目标可能随版本更新。来源见[官网首页](https://fanqienovel.com/)和[该次首页脚本](https://lf-fe.fqnovelstatic.com/obj/novel-fanqie-fe/toutiao/muye/Home.608a201c.js)。

使用 Android Build Tools 35.0.0 的 `aapt2 dump badging <APK>` 与 `apksigner verify --verbose --print-certs <APK>` 逐一核对。三份包名均为 `com.dragon.read`，各有一个当前签名者，v1、v2、v3 验证均通过。

| 样本 | versionName / versionCode | 文件字节数 | APK SHA-256 |
| --- | --- | ---: | --- |
| 官网下载 | 7.4.7.32 / 74732 | 150523119 | `0bba13c03366d0406c10d1062ae36eb64781049d072a691501720e811a2dfa1f` |
| 旧版归档 | 7.2.5.32 / 72532 | 135258081 | `95889d1a1ad0b11ed2451eedf0389516e1382640182026e82eb515e04fbc04fd` |
| 云手机留样 | 7.2.5.32 / 72532 | 186613854 | `2aebb1e98f96f8f4f66e136c435a6b93b6576d849f836d3d6e2028e44cacb36b` |

官网包与旧版归档的当前签名证书 SHA-256 均为 `1a5a89132e82ed5b9b2aa05cbf138b6a00096326cf90a1c17480aa0af1f0a163`，云手机留样为 `dad61dc4e25b467f7e723d36887f1dd740fa5c3d6ad1a70115ba54794d8df248`。再次在云手机上按 `pm path com.dragon.read` 定位安装文件，设备侧计算的 SHA-256 与表中的留样一致。该次比对给旧版归档的签名身份提供了独立来源。云手机留样与归档的代码也存在前文记录的差异，在线阅读页版本提示的触发原因仍待运行对照。

### 2026-11-30 同版本归档包与云手机包的布局预加载代码对照

证据等级为 `Static only`。上节两个 7.2.5.32 样本的签名证书和 `classes3.dex` 均不同。本次按整包 SHA-256 锁定这两个文件，从各自的 `classes3.dex` 枚举类定义。两份均含 `com.dragon.read.asyncinflate` 包下的 45 个类，另选取设备上承载版本提示文字的 `com.dragon.read.base.basescale.ScaleTextView`。用 baksmali 2.5.2 单线程反汇编，关闭调试信息和自动生成的访问器注释，采用顺序标签，核对两侧完整的类名清单与输出文件。46 对类的反汇编文本逐字节相同，包括异步加载线程、管理器和异常栈中的上下文类。

从两份 APK 分别解压 `classes7.dex`（定义 `KmpReaderSearchStatusView`）、`classes9.dex`（定义 `ReaderViewLayout`）、`resources.arsc`、`res/g/ani.xml` 和 `res/g/arp.xml`，五对条目分别逐项计算 SHA-256，结果一致。因此上节所见的上下文类型转换、相关布局和这些预加载类的实现，在本次比较范围内都未见差异。运行时传入的上下文、在线内容和版本提示的触发原因仍需另外验证。

复核命令为 `python check_reader_preload_pair.py <归档APK> <云手机留样APK> --baksmali-classpath <类路径>`，类路径需包含 baksmali、dexlib2、util 2.5.2 及兼容依赖，本次使用 Guava 31.1-jre 和 JCommander 1.64。校验器要求指定清单中的五对条目相同，并以 `classes3.dex` 整体不同作对照。传入官网下载的 7.4.7.32 代替归档包时，整包哈希校验拒绝。采集时 ADB 仅列出既有云手机，Windows 可用物理内存约 747 MiB，本轮未启动本地模拟器或替换设备上的安装包。[离线校验器](../platforms/bytedance/tomato/python/check_reader_preload_pair.py)

### 2026-11-30 同版本运行对照的云手机基线

证据等级为 `Sample verified`。原有采集脚本只接受云手机 APK，并以观测到预加载异常作为点击书名的前提。本轮新增 `observe_reader_open.py <书名> --compare-builds --log-windows` 模式，按整包哈希识别前述两份 7.2.5.32 样本，正常冷启动后在书城首次定位到唯一匹配的书名时打开。分别在点击前和复查结束后，从本轮启动时间起按 PID 提取已观察到的异常链。该模式允许异常链为空，也保留无法识别的页面状态。

两本书在云手机留样上各冷启动一次。《风流仙医》到主页用时 2064 ms，《请活到天明时分》用时 1875 ms。两次在点击前均已记录到一条预加载异常链，截至复查结束仍各有一条。两次均从书籍介绍页左滑后显示版本提示，复查时相同，主页与阅读页主进程 PID 保持一致。两次实测均出现异常，因此没有取得“未观察到异常时打开在线书”的设备样本。

两份私有报告为 `reader_open_20261130_184445_812086.json`（SHA-256 `d394e3f355b894696c27524daf67b14d81a90988bc1ae2c17ce98f5ba71cd62d`）和 `reader_open_20261130_184629_978254.json`（SHA-256 `b5f9b47d4cf251d440b2576285790d2a5d36a01c2aa3cac6c0df632319214152`）。采集脚本本轮 SHA-256 为 `5d230b3b1f46d393d1c76e27e680244129648d3cc7a31f957fe53d1f6cf63aa6`。五个模拟输入用例验证了两种已知样本均能在观察不到预加载异常时继续、未知哈希会被拒绝，以及旧模式的两条拒绝路径。当前唯一在线设备运行云手机留样。本机 AVD 配置为 2 GiB 内存、4 个虚拟 CPU，检查时主机仅约 735 MiB 可用内存。本次未重跑归档包；其已有的同章运行对照见下节。

### 2026-11-30 复核 10 月 31 日的同书同章运行对照

证据等级为 `Sample verified`。10 月 31 日在同一台 Android 13 设备上先后全新安装两个 7.2.5.32 样本，打开《凡人修仙，炼气长生（叩问仙缘）》第 1 章《仙缘令》。本次复看原图，恢复官方签名归档包后，截图可见章节标题和多段正文；仅重签的对照包截图显示“当前版本不安全，请到正规应用市场下载”。该提示在对照包的阅读页无障碍 XML 中恰有一个匹配节点。正文由截图确认。应用包管理记录中的原版和恢复版 APK SHA-256 均为 `95889d1a1ad0b11ed2451eedf0389516e1382640182026e82eb515e04fbc04fd`。当时的重签对照包 SHA-256 为 `125f9633912e3e150afb8513bbba5c0161361b643378ef6e45fbc9aa383d3d20`，与 11 月 30 日的云手机留样不同。[10 月 31 日运行记录](../platforms/bytedance/tomato/evidence/vm9_package_identity_control_20261031.json)

本轮重新计算书城与阅读页的四份 PNG、四份 XML 以及两份 APK 的哈希，均匹配历史记录。两份 APK 排除目录、JAR 签名清单及签名文件后，剩余的 21,768 个 ZIP 文件路径和解压内容逐项一致。两次全新安装的时间和设备注册状态可能不同；当时未采得重签对照包对应的 HTTP 或业务错误码。这组观测能确认同章的显示差异，仍不足以将触发条件唯一归到证书。可用 `--visual-dir <原始截图与XML目录>` 复核图像和界面记录。[校验器](../platforms/bytedance/tomato/python/verify_vm9_package_identity_control_20261031.py)

### 2026-11-30 在现有云手机上复测 10 月对照的同一章节

证据等级为 `Sample verified`。云手机安装的 7.2.5.32 整包 SHA-256 为 `2aebb1e98f96f8f4f66e136c435a6b93b6576d849f836d3d6e2028e44cacb36b`。从桌面入口冷启动到书城耗时 1932 ms。在应用搜索框输入“叩问仙缘”，搜索结果有同名开头的其他作品，按书籍介绍页的完整标题“叩问仙缘（凡人修仙，炼气长生）”核实目标。与 10 月记录相比，主标题和括号内别名的顺序对调。首次从介绍页左滑后，阅读页显示“当前版本不安全，请到正规应用市场下载”。

打开阅读菜单和目录，目录同时显示完整书名和“第1章 仙缘令”。点选该章节行后目录关闭，页面仍显示同一提示，正文未显示。两次选章后采集的完成时间相隔约 9.6 秒。两次及首次左滑后的三个全屏 PNG 的 SHA-256 均为 `bbda265b6912588762309ba1b65ba94eb3dbb4e92c1dcf0ea278c2e51a342056`，三次读取的提示文字均来自 `com.dragon.read:id/d8u`。七个阶段的包哈希和主进程 PID 保持一致。

本地采集目录为 `reader_same_chapter_20261130_cloud`。目录页 `contents.json` 摘要为 `cd8a95c6a8fc062049db7e98cef4056f87c1c09d64fc95e807011b9b651c0c5b`，选章后 `chapter_selected.json` 与复查 `chapter_recheck.json` 摘要分别为 `9756be35f3031b809e6e7bad55c18958b0fbb32b16d955f8acf30e07a50641aa` 和 `63dbc1cca4f20340b13c15d1ea928d9e5bafce44c4ee60d709eba905eb5c4e3f`。此前同章的官方签名包显示了正文，仅重签对照包显示版本提示。本次为第三个样本的独立运行，测试日期和安装状态不同，未采集章节请求的响应码。[10 月同章对照](../platforms/bytedance/tomato/evidence/vm9_package_identity_control_20261031.json)

### 2026-11-30 同一云手机的官网章节可读性对照

证据等级为 `Sample verified`。从上节阅读页的分享面板复制作品链接，跟随分享页取得公开作品编号 `7400615416709532697`。官网作品标题为《凡人修仙之问道长生》，与客户端介绍页显示的《叩问仙缘（凡人修仙，炼气长生）》不同。按分享链接中的编号核对，官网目录中“第1章 仙缘令”对应章节编号 `7400615469490635289`。“第150章 又见仙缘令”为另一个链接。主机从公开作品页和章节页均收到 HTTP 200，章节页标题同时包含官网书名和“第1章 仙缘令”。[官网目录](https://fanqienovel.com/page/7400615416709532697) · [官网章节页](https://fanqienovel.com/reader/7400615469490635289)

用同一台云手机的 Via 浏览器打开上述公开章节链接。屏幕上可见章名和多段正文，开头与 10 月 31 日官方签名包的同章截图一致。随后切回番茄，Android 报告 HOT，前台为 `ReaderActivity`，与上节选章时主进程 PID 和 APK 哈希相同。再次通过界面节点读到“当前版本不安全，请到正规应用市场下载”。两次观察表明，该章在此次复测时仍可通过官网阅读；客户端提示的触发条件和章节接口的响应码仍未知。

本地证据目录为 `reader_web_chapter_20261130_202453_881`。官网阅读画面 `browser.png` 的 SHA-256 为 `90273e2e2e5c0fdef39a6f5d6d2b3d89f5bd0ed8cc2d946fe1f69c98701795a5`。切回客户端的画面 `app_return.png` 与节点记录 `app_return.json` 的 SHA-256 分别为 `8298cb7a4d763b3b5698f69b900106915ed5e525ecc831bd5f0e4ca0f34052e4` 和 `9bfd5cf14c1a08061981d24c988df50a5d6941268ba926f18819b52de4775520`。

### 2026-11-30 Android 13 覆盖更新的签名兼容性

证据等级为 `Sample verified`。同一云手机报告 API 33。Android Build Tools 35.0.0 的 `apksigner verify --min-sdk-version 33 --max-sdk-version 33 --verbose --print-certs` 对三份 reader 样本的 v3 验证均通过，每份只有一个当前签名者。用 `apksigner lineage --in <APK> --print-certs` 读取轮换记录，官方归档 7.2.5.32 和官网下载的 7.4.7.32 具有相同的两代证书。旧证书 SHA-256 以 `c6bbd352` 开头，当前证书以 `1a5a8913` 开头，两项的 `installed data` 均为 true，`rollback` 均为 false。云手机 7.2.5.32 的当前证书以 `dad61dc4` 开头，工具报告其 APK 没有有效轮换链。根据 Android 13 的常规替换安装检查，官方旧版满足更新到官方新版的签名条件；云手机现装样本与官网新版不满足该条件。此判断只涉及覆盖更新的签名兼容性。[Android 13 包管理器源码](https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-13.0.0_r1/services/core/java/com/android/server/pm/PackageManagerServiceUtils.java)

在同一台设备使用独立包名的测试应用验证包管理器行为。先安装版本 1，在应用私有目录创建标记文件。异签的版本 2 执行 `adb install -r` 时返回 `INSTALL_FAILED_UPDATE_INCOMPATIBLE`，随后读到的安装版本仍为 1，标记文件存在。同签名的版本 2 覆盖成功，安装版本升至 2，标记文件仍存在。测试包已移除，番茄安装文件在实验前后均为前述云手机留样哈希。真实番茄包只做了只读核验，本次未直接尝试替换安装，也没有测量应用内版本提示的触发逻辑。[设备对照脚本](../platforms/bytedance/tomato/python/check_android_update_control.py)

### 2026-11-30 阅读页如何显示业务码 110 的版本提示

`Static only`。在官方与云手机的 7.2.5.32 样本中，阅读页处理 `ErrorCodeException` 时，业务码等于 `110` 的分支读取 `string/ceg`（`0x7f061114`）。该默认资源的完整文本为“当前版本不安全，请到正规应用市场下载”。阅读页把字符串交给 `CommonErrorView.setErrorText`，最终写入 `id/d8u` 文本控件。两个样本中承载这段逻辑的 DEX 内容相同。官方 7.4.7.32 样本的阅读页也将 `110` 映射到相同的完整文本，资源变为 `string/cuw`（`0x7f06137c`）。新版结论来自离线检查。

`Sample verified`。11 月 30 日在 API 33 云手机上查询已安装应用的资源，`string/ceg` 从默认配置解析为上述完整提示。前台 `ReaderActivity` 的界面树中恰有一个 `com.dragon.read:id/d8u` 节点显示该文本，与此前点选“第1章 仙缘令”后的界面记录一致。本次选章没有采集到对应请求的响应，单凭提示无法确定这次的业务码或拒绝原因。

11 月 17 日，同一云手机 APK 的独立运行在阅读 JSON 输入、解码和消费三个阶段均记录到 `code=110`。原始采集的 SHA-256 与报告一致，为 `e5cf1e0b77b17f99ab595d6cab8d522d4faa19a00000adae6c4e8f83246fac0c`。该记录确认业务码到达客户端消费端，其服务端来源仍待验证。另一次 10 月 31 日运行在不同的插桩 APK（SHA-256 以 `305166cd` 开头）上记录到 HTTP `200`、业务码 `110` 和 `ILLEGAL_ACCESS`。这次运行与仅重签的同章对照属于不同实验。[11 月 17 日客户端记录](../platforms/bytedance/tomato/evidence/vm9_reader_json_provenance_20261117.json) · [10 月 31 日插桩样本记录](../platforms/bytedance/tomato/evidence/vm9_networkparams_runtime_20261031.json)

### 2026-11-30 重选《仙缘令》时的应用日志与静置对照

证据等级为 `Sample verified`。在上述云手机现装样本的 `ReaderActivity` 中，版本提示在打开目录前已可见。核对目录的完整书名后点选“第1章 仙缘令”。以设备时钟记录点选前至复查结束的 18.729 秒，按应用 UID 读取 `main`、`system` 和 `crash` 缓冲区，共得到 17 条记录，全部来自同一主进程。从窗口起点算起，第 3.045 秒推荐模块 `ReRankManager` 记录 `chapterIndex=0`、`pageIndex=-1` 和章节编号 `7400615469490635289`，与该章官网编号一致。3 毫秒后，该模块记录排序失败，原因为 `merge or item list is null or empty`。其中 12 条 E 级记录来自两个图片缓存选项读取布尔空值，`isEnableBigImgCache` 和 `isSplitMemCache` 各 6 条。点选后的目录已收起，阅读页仍显示原提示。这段日志没有章节响应状态、业务码 `110` 或 `ILLEGAL_ACCESS`，也没有证据说明本次重选发起了新的章节请求。

随后保留同一前台页面和主进程，静置 31.270 秒，期间按相同方式读取界面并截图。该应用在相同缓冲区和筛选条件下有 0 条记录。按 `id/d8u` 的屏幕坐标 `[207,1186][873,1238]` 裁出提示区域，重选后、静置时和此前同章 `chapter_selected.png` 三张截图的 RGB 像素摘要均为 `bb0f51cdb5eff743a81a4cafb5fe9152b0fc6775f1b9762b645b50caa1e2b281`。排序失败和缓存异常出现在已有提示的重选过程中，提示首次出现的原因仍待确认。

本地采集目录为 `reader_chapter_log_20261130_214231`。选章与静置记录 `window.json`、`idle.json` 的 SHA-256 分别为 `e32718f8f50d306beb24bdcd8cc050d7ec9c52b451df521ebd36033867aeaf8d`、`b5573bf37e8388473384a38f4357d7a20888538e0e0fd5fe6343f1db3f2745ac`，已核对其中引用的两份日志与三张截图的文件摘要。

### 2026-11-30 从书封左滑到版本提示的首次画面与实时日志

证据等级为 `Sample verified`。在同一云手机现装 APK 上做两次进程冷启动，保留应用数据。两次都从书架的历史记录点选《凡人修仙，炼气长生》，在 `ReaderActivity` 核对完整书名“凡人修仙，炼气长生（叩问仙缘）”和“左滑开始阅读”。两次到达首页的系统启动耗时分别为 1892 ms 和 2137 ms。

第一次在设备端执行左滑并连续截图，用设备时钟记录每张截图开始和完成的时刻。以发出左滑命令为零点，435 至 769 ms 采集的第一张图中央只有四点加载动画。990 至 1344 ms 采集的第二张图已经显示“当前版本不安全，请到正规应用市场下载”，后两张仍显示同一提示。三张图在 `id/d8u` 坐标处的 RGB 像素摘要都与上节一致。截图只给出观测区间，故 1344 ms 是首次看到提示的时间上界。该轮在操作后按应用 UID 与主进程 PID 分别回读可用的日志缓冲区，均未取到左滑后 5756 ms 窗口内的应用记录。

第二次从强停前开始持续接收按应用 UID 筛选的 `main`、`system`、`crash` 和 `events` 日志。点选历史记录后采集到阅读页的创建与恢复事件。左滑后 9068 ms 内共记录 134 条日志。第 1179 ms，`ReRankManager` 记录 `chapterIndex=0`、`pageIndex=-1` 及与官网《仙缘令》一致的章节编号；第 1195 ms 记录排序输入列表为空。第 5615 ms 已通过界面节点和前台活动确认版本提示可见。第 6511 ms 下载器记录对象存储错误 `4008`（`The specified key does not exist.`），第 6628 ms 记录 HTTP `404`。这组下载日志没有该章编号，且出现在已确认提示可见之后。左滑窗口内未见 `110` 或 `ILLEGAL_ACCESS`，本次章节响应码仍未知。

本地目录为 `reader_cold_chapter_20261130_214952`。第一轮的 `swipe.json` 摘要为 `a78e518f44e7e1601ce2fefb7d50bfedc7e4e2be894c668b65ce624ebd620f22`。第二轮的 `live_215729/report.json` 与实时日志 `live.log` 摘要分别为 `3234a9c5e82b3d8d49a0362cfc70d7a1106cb1843f993d53afe58b8f66ffaca1` 和 `b6ff7977b053be5dec9a709825576c939a041ac5f73f8622e4de57362f438b88`。两轮时间各自相对本轮左滑命令计算。

### 2026-11-30 用阅读页插图区分业务码 110 和下架分支

`Static only`。在云手机 7.2.5.32 的 `classes9.dex` 中，阅读页 `by4.m.d1(View, Throwable)` 同时选择错误文案和插图。`110` 分支读取固定版本提示，并且是本方法中唯一将插图名设为 `empty` 的分支。`101004` 分支采用异常的 `getError()` 文本，并使用 `book_removed`。审核分支使用 `chapter_under_review`，通用路径保留初始值 `network_unavailable`。`CommonErrorView` 分别接收选定的文字和图名。因此，即使 `101004` 携带了相同文字，两条分支在这个方法里仍会选择不同插图。

`Sample verified`。云手机现装包的 SHA-256 与本地比对 APK 一致。阅读页的 `id/d8l` 图片位于 `[361,780][718,1137]`，其下方 `id/d8u` 显示版本提示。分别从 APK 内四套插图的 `images/img_1.png` 读取背景图层，在上节冷启动首次显示提示的截图上分别拟合平移与等比缩放。拟合使用间隔 21 像素的网格，复核使用错开的 7 像素网格，在半径 145 像素内比较 1347 个点。下表给出 0 至 255 色值的逐通道平均绝对误差，完全匹配为 0。加载帧用于负对照。复核帧和首次提示帧使用相同坐标与变换，均来自这台设备。

| 候选插图 | 前一张加载帧 | 首次提示帧 | 本次前台复核帧 |
| --- | ---: | ---: | ---: |
| `empty` | 63.285 | 3.703 | 3.703 |
| `book_removed` | 90.891 | 53.463 | 53.463 |
| `chapter_under_review` | 52.605 | 69.424 | 69.424 |
| `network_unavailable` | 30.510 | 54.554 | 54.554 |

现场截图 `reader_error_art_20261130_221642.png` 的 SHA-256 为 `bbda265b6912588762309ba1b65ba94eb3dbb4e92c1dcf0ea278c2e51a342056`。按已核对的阅读页方法，此次屏幕上的插图和文字组合支持客户端走了 `110` 分支。现装包标志不含 `DEBUGGABLE`，`run-as` 也返回 `package not debuggable`。本次未直接观测异常数值，页面比对无法确定该次章节响应或服务端拒绝原因。用 `python compare_reader_error_art.py <APK> <截图>` 可复算表中数值，固定坐标适用于此次 1080 × 2340 阅读页布局。[离线比对脚本](../platforms/bytedance/tomato/python/compare_reader_error_art.py)

### 2026-11-30 同一阅读进程内往返选择《仙缘令》和《三娃子之死》

`Sample verified`。在云手机现装 7.2.5.32 的同一个 `ReaderActivity` 主进程中，从《凡人修仙，炼气长生（叩问仙缘）》的目录依次点选第 1 章、第 2 章，再返回第 1 章。每次均核对点选前的章名、点选后目录已收起、阅读页的提示节点和屏幕截图。每个点选窗口都捕获了同一主进程 `ReRankManager` 写出的一条章节索引与编号。第三次点选前，目录已自动滚至第 2 章。重新启动日志采集，向上滚动并点选第 1 章。两份日志均覆盖各自对应的点击与截图。

| 目录点选顺序 | 日志章节索引 | 日志章节编号 | 点击命令开始至章节日志 | 与 `empty` 插图的平均 RGB 误差 |
| --- | ---: | --- | ---: | ---: |
| 第 1 章《仙缘令》 | 0 | `7400615469490635289` | 54 ms | 9.141 |
| 第 2 章《三娃子之死》 | 1 | `7400646995532055065` | 140 ms | 7.620 |
| 第 1 章《仙缘令》 | 0 | `7400615469490635289` | 47 ms | 9.133 |

三次 `id/d8u` 均显示“当前版本不安全，请到正规应用市场下载”，文字区域 RGB 像素摘要均为 `bb0f51cdb5eff743a81a4cafb5fe9152b0fc6775f1b9762b645b50caa1e2b281`。上节离线比对脚本对三张图都给出 `empty` 误差最小，其他候选的误差均大于 54。主机访问第 2 章编号对应的官网公开页得到 HTTP 200，网页标题包含“第2章 三娃子之死”。这次测试确认两章之间切换后都显示相同提示。三个点击窗口均未捕获章节接口响应，无法据此区分复用已有错误状态和两章各自收到新的错误响应。[第 2 章官网页面](https://fanqienovel.com/reader/7400646995532055065)

本地目录为 `reader_adjacent_chapters_20261130_223933`。`run.json` 的 SHA-256 为 `a03b00c9a2a1055b569ffa82c6b6e46c4ae72944c344060eda728df125f4be8a`。前两次点击的 `live.log` 与回程的 `return.log` 摘要分别为 `153eb5e314519c90d1c6c8b4df155a5cfb57fb68d06f187269c5d6cca46719ef`、`e49296c15e2dc89aedaed16b2748491141cc6b95d75160cab0b9e78e0ab881e6`。已核对记录中全部六张目录及阅读页截图的文件摘要。

### 2026-11-30 新阅读进程从书封直接打开第 2 章

`Sample verified`。在同一台云手机上保留应用数据，使用上节同一 7.2.5.32 样本。先选第 1 章《仙缘令》，连续两次记录前台阅读页的 Android 视图树，再选第 2 章《三娃子之死》。在同一 `ReaderActivity` 中，三次记录的可见错误容器 `d8m`、插图 `d8l` 和提示文字 `d8u` 各自保持相同的对象标识。视图树中还有同名的零尺寸控件，此处只比较有实际尺寸的控件，并核对 `d8u` 与屏幕文字节点边界一致。

随后强停应用，确认旧主进程已退出。系统报告冷启动耗时 2289 ms。新进程从书架历史进入同一本书，实时日志记录了新阅读页的创建和恢复。书封显示“左滑开始阅读”，当时没有已展开的错误控件。点书封上的完整书名调出菜单，从目录直接选第 2 章。点击前的目录仍可读到书封节点，版本提示节点为零。新进程自启动至该次点击前没有捕获到 `ReRankManager` 的章节编号。点击后 127 ms，同一进程记录索引 `1` 和章节编号 `7400646995532055065`。阅读页随即核验到“当前版本不安全，请到正规应用市场下载”。经目录回到第 1 章后，日志索引回到 `0`，可见错误控件在新进程内继续复用。

第二章可以在没有先显示第一章错误的新阅读进程中重现提示，旧进程中的控件实例无法跨这次重启保留。本次保留了应用本地数据，采集没有取得章节接口响应，因此仍无法区分持久化错误状态和新的业务错误。采集目录为 `reader_view_lifetime_20261130_233427`。已核对 6 张页面截图和 4 张目录截图的摘要。连续实时日志 `session.log` 的 SHA-256 为 `2fdcb1455d1ffeb993cebd8ad42509e08767269429ea1e08b5448dac2b6391bb`，书封记录 `cold_open.json` 与直接选第 2 章后的 `cold_second.json` 摘要分别为 `89da6d5a45977054757598ccef1f0f777af0eacd54dd01c45adba40dca2a99b1` 和 `a2aea6c1d98e6da794179f17e667cbd3561b2152be39c2d6bfac473ec0617215`。

### 2026-12-01 新工作资料首次搜索时进入点字验证

`Sample verified`。在同一云手机上新建 Android 工作资料，使用 `install-existing` 启用主用户现装的 7.2.5.32。两边的 APK SHA-256 均为 `2aebb1e98f96f8f4f66e136c435a6b93b6576d849f836d3d6e2028e44cacb36b`，应用 UID 和 Android 报告的 `ceDataInode` 各不相同。工作资料首次打开应用时显示欢迎页。开启简单体验模式后，书城出现“开启完整模式获得更丰富内容”和书名搜索框。在搜索框输入“叩问仙缘”后，应用进入点字验证页。新资料使用的模式也应计入和主用户比较时的实验条件。

已核对欢迎页、模式选择、书城、搜索框和验证页五张截图的哈希。实时日志在搜索之前结束。从 Android `events` 缓冲区按工作资料的应用 UID 回读到本轮 `SearchActivity` 和 `BdTuringVerifyActivity` 的创建与恢复事件各一条。采集截至验证页，第 2 章尚未打开，独立应用数据下能否重现版本提示仍待验证。

本地采集目录为 `reader_fresh_profile_20261130_235532`。`search_lifecycle_events.json` 的 SHA-256 为 `35b4cd9e5daf74634416b47f825b8d24ee3144ab006ecb72a09590da72259cf2`，`search_endpoint.png` 的 SHA-256 为 `d83b5661f8e401de3accb96e9397e4a3f65ee44df963c56e1df74e79bc466932`。

### 2026-12-01 工作资料与主用户打开《三娃子之死》的对照

`Sample verified`。人工完成上节的点字验证后，工作资料的搜索页显示目标作品及作者乌头附子。打开结果，在书封确认完整书名《叩问仙缘（凡人修仙，炼气长生）》，从目录直接选择“第2章 三娃子之死”。阅读页截图显示该章标题和多段正文。首次截图和 36.445 秒后的复查截图在 `(50,135)` 至 `(1030,2030)` 的标题及正文区域内 RGB 像素一致。工作资料按 UID 采集的日志没有出现该章公开编号，章节身份由书封、目录与正文画面核对。

保存证据后移除本次新建的工作资料，Android 用户列表中只剩主用户。回到主用户原有阅读页，再从同一本书的目录点选第 2 章。主进程在点击后 68 ms 记录索引 `1` 和编号 `7400646995532055065`，随后 `id/d8u` 仍显示“当前版本不安全，请到正规应用市场下载”。本轮同一设备上的两次操作使用同一份 APK。工作资料有独立的应用数据和 UID，开启了简单体验模式，并刚完成了搜索验证；这组对照无法单独确定缓存、模式或验证状态对结果的影响。本轮未取得两边的章节接口响应。

采集目录沿用 `reader_fresh_profile_20261130_235532`。工作资料的正文截图 `verified_chapter_two.png` 与主用户提示截图 `owner_chapter_two.png` 的 SHA-256 分别为 `4fcc91c5a55b90e60340a20cd7d5f8c7d21c0189a897c7536c7092c3fb950532` 和 `cb7cb6e0e7c60d555e7011704e84a321946871125fe501e8ea87ec5ed078efeb`。

### 2026-12-01 主用户从搜索结果进入第 2 章及体验模式核对

`Sample verified`。恢复云手机 ADB 后，核对当前 Android 用户为主用户，现装 APK 的 SHA-256 与上节一致。此次书城首页曾显示“网络出错，请点击重试”，随后通过“我的”页进入应用的 `SearchActivity`，从历史搜索词提交“叩问仙缘”。核实结果作者为乌头附子，点入后在书封确认完整书名《叩问仙缘（凡人修仙，炼气长生）》和“左滑开始阅读”。从书封目录直接点选“第2章 三娃子之死”。主进程在点击后 163 ms 记录索引 1 和编号 `7400646995532055065`，阅读页的 `id/d8u` 显示“当前版本不安全，请到正规应用市场下载”。工作资料经搜索结果、书封、目录进入同一章时曾显示正文。至此，主用户从阅读历史和搜索结果进入均复现了提示。

随后只读查看主用户隐私政策第 1.2.6 节，屏幕上的“简单体验模式”开关对应 `android.widget.ToggleButton`，节点为 `checkable=true`、`checked=false`。此前成功显示正文的工作资料已主动开启该模式。两组的应用数据、UID 和验证经历也不同，尚未单独验证模式的作用。本次采集目录为 `reader_owner_search_20261201_control`。章节截图 `chapter_two.png`、模式截图 `owner_mode_verified.png` 的 SHA-256 分别为 `166b53ce56bfe0603e07051e730966c44cfab21b058c628da92a505c5b97f3b5`、`581b8fb7ac10852a0deed6677efd59f62629fee3245e80eefa4999fdda018b36`。

另对上节 `reader_fresh_profile_20261130_235532` 的两份原始日志按同一窗口复算。取目录点击开始后前 2000 ms，仅计入阅读页主进程。显示正文的工作资料有 171 条记录，其中 `textlayout` 在点击后 165、268、295、400 ms 写出四条解析耗时。读取图片缓存选项时共记下 29 条空指针异常。显示版本提示的主用户有 31 条记录，这两类各为零。图片缓存异常可与正文显示同时出现。日志没有将这些排版事件关联到具体网络响应。Python 校验器同时核对对应截图哈希、阅读进程及日志对时间窗两端的覆盖。两组记录数和两类事件数已用 PowerShell 独立复算。[离线比对脚本](../platforms/bytedance/tomato/python/compare_reader_chapter_logs.py)

### 2026-12-01 工作资料安装同包名异签版本的设备对照

`Sample verified`。在同一台 Android 13 云手机上新建临时工作资料，生成一个独立包名的测试应用。先将同签名的版本 1 只装到主用户，在主用户应用私有目录创建标记文件，并确认工作资料的包列表中没有该应用。随后将另一个签名的版本 2 仅指定安装到工作资料。Android 返回 `INSTALL_FAILED_UPDATE_INCOMPATIBLE`。主用户仍为版本 1，标记文件存在，工作资料也没有新增该包。再将原签名的版本 2 仅指定安装到工作资料，安装成功。两个用户查询到相同的 `base.apk` 路径，主用户也已升至版本 2，标记文件仍存在。复跑原有单用户对照，异签拒绝、同签升级和私有标记的结果均与先前一致。

设备上的独立应用数据并不提供独立的 APK 签名和版本。通过常规工作资料安装无法让云手机现装番茄与同包名的官方异签客户端同时运行。测试结束后，用户列表只剩主用户，临时测试包已移除。实验前后主用户番茄的 APK 摘要与应用数据目录 inode 一致。归档的官网下载包离线核实为 `com.dragon.read` 7.4.7.32（74732），按 API 33 校验 v3 签名通过。官方版第 2 章的运行结果仍待独立设备复测。

本地采集目录为 `reader_profile_update_20261201_015554`。跨资料记录 `cross_profile.json`、单用户记录 `single_user.json` 的 SHA-256 分别为 `e66573f70aa0f96eca1fdf0071bc2ac43de5c679baa47c402dcc6ec0bb07969d`、`007ef9c2f17919b004203f0236e36db0a498e5431585a384bed4e9967fd75903`。现有脚本增加了 `--work-profile` 参数用于复算。[设备对照脚本](../platforms/bytedance/tomato/python/check_android_update_control.py)

### 2026-12-01 工作资料第 2 章正文与官网画面的文字比对

`Sample verified`。主机 Edge 打开章节编号 `7400646995532055065` 的官网公开页，收到 HTTP 200，标题为《凡人修仙之问道长生》第 2 章《三娃子之死》。截取网页实际渲染的开头四段，与工作资料首次打开该章及 36.445 秒后复查的两张既有截图比对。主用户同章版本提示截图作为负对照。四张原图均已复核 SHA-256。网页截图为 1728 × 1500，取区域 `(260,0,1480,275)`。三张手机截图均为 1080 × 2340，取相同的正文区域 `(50,320,1030,2080)`，边界按左、上、右、下记录，均排除章名。

Windows 简体中文 OCR 对官网片段识别出 104 个汉字。两张工作资料截图各识别出 103 个汉字，顺序均与官网前 103 个逐字一致。第四段末字“亏”及句号在手机画面中单独成行，裁图可直接读出“亏。”，整块和单行 OCR 均漏掉这一行。主用户错误画面与官网片段共有的最长连续汉字序列为 1 个字。上述计数只比较汉字，未计标点和空白。PowerShell 另行核对了完整前缀及负对照。此记录验证了工作资料画面中的正文内容，覆盖范围为截图可见的开头四段。[官网章节](https://fanqienovel.com/reader/7400646995532055065)

本地采集目录为 `reader_chapter_text_20261201_022830`。官网渲染截图 `official_chapter.png` 的 SHA-256 为 `d020c2c6b1ab053fe01f91fd9eee34389d2e5c010d3bd314d83b864404863ed7`；四张图的来源与裁剪摘要清单 `image_inputs.json` 为 `ec73a5edf88d0a22226878b41d426d5b9eff7b76b2efa843ea0f2208ea382a8c`，OCR 比对结果 `comparison.json` 为 `29a690ffab1cf65c3b512b4f1a427f30c6513622f0d39c981f4e21be50373078`。

### 2026-12-01 重新点选第 2 章与目录静置期间的应用流量

`Sample verified`。在云手机主用户的同一 7.2.5.32 阅读进程中，先点选《三娃子之死》并确认版本提示已显示。以下八轮均从该书目录开始，定位到第 2 章后等 2 秒，再在设备上执行点选或静置操作。操作后等待 6 秒，在窗口结束后检查目录或提示节点并截图。每轮操作前后各强制刷新一次 Android 网络统计，汇总番茄 UID 在 `UID stats` 中 DEFAULT 和 FOREGROUND 的 `tag=0x0` 历史桶，取累计值之差。主用户只有番茄使用该 UID。实际从操作开始至末次刷新开始经过 6028 至 6071 ms，每次刷新调用用时 86 至 137 ms。

| 轮次 | 目录操作 | 接收字节 | 发送字节 | 接收包数 | 发送包数 | 窗口后画面 |
| ---: | --- | ---: | ---: | ---: | ---: | --- |
| 1 | 静置 | 79 | 119 | 1 | 2 | 目录 |
| 2 | 点选第 2 章 | 11,425,875 | 34,671 | 7,815 | 610 | 版本提示 |
| 3 | 点选第 2 章 | 0 | 0 | 0 | 0 | 版本提示 |
| 4 | 静置 | 52 | 52 | 1 | 1 | 目录 |
| 5 | 点选第 2 章 | 11,418,637 | 45,665 | 7,855 | 816 | 版本提示 |
| 6 | 静置 | 79 | 119 | 1 | 2 | 目录 |
| 7 | 静置 | 2,575 | 2,954 | 26 | 29 | 目录 |
| 8 | 点选第 2 章 | 11,369,458 | 61,736 | 7,825 | 1,456 | 版本提示 |

四次点选后主进程分别在 54、48、59、75 ms 记录第 2 章索引 1 和编号 `7400646995532055065`。第 3 轮的编号确认了点击生效，统计窗口内 UID 的四项计数均无增量。第 2、5、8 轮均记录了推荐模块的排序输入列表为空。UID 流量涵盖应用内所有网络活动，既不能把三笔约 11.4 MB 的接收量归为章节内容，也不能判断本次章节响应码。这八轮测的是已有提示下的重新选章，未测提示首次出现前的流量。

本地采集目录为 `reader_uid_traffic_20261201_030937`。已核对八张截图摘要，以 PowerShell 从原始前后读数独立复算表中四项增量。含时间戳和逐桶读数的 `samples.json` SHA-256 为 `d87e832a5b3cd08ec98d6a4a9513289c464bc277475bd3470eaf49ec714c9483`，同步应用日志 `reader.log` 为 `e917cbd624d9fddeb5e76939fca027fb3c5e2ff5c0909f373fc05f50a56e7dc6`。[Android UID 流量采集器](../platforms/bytedance/tomato/python/sample_android_uid_traffic.py)

### 2026-12-01 冷启动后首次选第 2 章与书封目录静置的应用流量

`Sample verified`。在云手机主用户上对同一份 7.2.5.32 APK 做六次进程冷启动，保留应用数据。每轮均确认旧进程退出、系统报告冷启动、新 PID 对应的阅读页有创建事件。从书架历史进入同一作品，核对书封和目录仍有“左滑开始阅读”节点，版本提示节点为零。在第 2 章目录项可见后等 2 秒，按下表顺序点选或静置，使用上节的 UID 采集器统计随后约 6 秒的流量。两种条件均在窗口中截取一帧，使用设备时钟记录截图开始和结束时刻。

| 配对 | 顺序与操作 | 接收字节 | 发送字节 | 窗口内截图完成时刻（相对操作开始） | 截图内容 |
| ---: | --- | ---: | ---: | ---: | --- |
| 1 | 1 静置 | 33,791,213 | 341,821 | 2407 ms | 目录 |
| 1 | 2 点选 | 39,516,019 | 560,435 | 2531 ms | 版本提示 |
| 2 | 3 点选 | 39,180,502 | 370,857 | 2144 ms | 版本提示 |
| 2 | 4 静置 | 39,088,342 | 496,863 | 2450 ms | 目录 |
| 3 | 5 静置 | 39,344,679 | 537,496 | 2241 ms | 目录 |
| 3 | 6 点选 | 39,582,738 | 325,690 | 2456 ms | 版本提示 |

三次点选后，主进程分别在 185、350、277 ms 记录索引 1 和第 2 章编号 `7400646995532055065`。三张窗口内截图的提示文字区域均与上文已核实的提示像素一致。三个静置窗口内的截图仍显示与操作前逐像素一致的第 2 章目录行。实际末次流量刷新开始于操作后 6029 至 6087 ms。点选减静置的接收量依次为 5,724,806、92,160、238,059 字节。冷启动后仅停留在目录也会产生数十 MB 的应用流量；本次 UID 计数及日志无法将这些字节分配到章节请求，也没有确认该次章节响应码。

本地采集目录为 `cold_chapter_traffic_20261201_034340`。每轮保存了操作前的目录截图、窗口内截图、带前后计数桶的 `sample.json` 及应用日志。独立核对 12 张截图的摘要、六个不同 PID、窗口内截图的起止时刻，以及每轮收发字节和包数的四项差值。24 份文件的摘要清单 `manifest.sha256` 的 SHA-256 为 `c95b31acb7ca169be68aa8d4d5c0b9d3b9f554381c09936b51b199e7865b79b1`。[Android UID 流量采集器](../platforms/bytedance/tomato/python/sample_android_uid_traffic.py)

### 2026-12-01 目录流量下降后首次选第 2 章与目录静置的对照

`Sample verified`。在同一云手机主用户、同一 APK 和保留应用数据的条件下冷启动四次。每次从书封进入同一作品目录，确认第 2 章可见且没有版本提示。采集前约定，每个目录静置窗口持续 6 秒，将该窗口开始前与上一窗口结束后的间隙流量计入本窗。连续两窗收发总量各不超过 65,536 字节时，再执行预定操作，单轮上限为 18 窗。四轮依次为静置、点选、点选、静置，使用不同的新 PID，全部达标。再次核对目录及 PID 后，单独测量正式操作及其后 6 秒的 UID 增量。

| 轮次 | 操作 | 达标等待（秒／窗数） | 达标至正式窗口间隙（秒／收发字节） | 正式窗口接收字节 | 正式窗口发送字节 | 窗口内画面 |
| ---: | --- | --- | --- | ---: | ---: | --- |
| 1 | 静置 | 98.498／15 | 3.553／0 | 91 | 143 | 目录 |
| 2 | 点选第 2 章 | 79.053／12 | 4.150／4,506 | 11,408,571 | 43,715 | 版本提示 |
| 3 | 点选第 2 章 | 53.827／8 | 3.656／67,700 | 11,512,513 | 42,204 | 版本提示 |
| 4 | 静置 | 53.658／8 | 3.742／7,898 | 7,915 | 894 | 目录 |

两次点选后，主进程分别在 181、140 ms 写出索引 1 和《三娃子之死》的编号 `7400646995532055065`。在 2550、2467 ms 完成的窗口内截图中，提示文字区域都与先前核验过的像素一致；两个静置窗口的截图中，第 2 章目录行均保持原样。第 3 轮在两个达标窗口之后、正式操作之前另有 67,700 字节，超过单窗阈值，已从正式读数中分开列出。两次选章均伴随约 11.4 至 11.5 MB 接收量。UID 统计涵盖整个应用，不能据此认定这些字节属于章节响应，也没有取得该次响应码。

本地采集目录为 `quiet_chapter_traffic_20261201_043805`。20 份原始记录及截图的清单 `manifest.sha256` 的 SHA-256 为 `76f5ab63032d561bd502f4634d84643e0caf08b6716bcb5cfb09f1106dd114a7`。PowerShell 独立复算了 43 个静置窗口及 4 个正式窗口的收发字节和包数。离线校验器另核对达标顺序、截图时间与像素、章节日志以及正式操作坐标。[离线校验器](../platforms/bytedance/tomato/python/verify_reader_quiet_traffic.py)

### 2026-12-01 低流量目录中按返回键回书封与首次选第 2 章的对照

`Sample verified`。上一组实验的静置对照保持目录打开。本组在同一 Android 13 云手机主用户、同一番茄阅读 7.2.5.32 和保留应用数据的条件下，分别按系统返回键收起目录或点选《三娃子之死》。两种操作都会关闭目录。每次冷启动后均从作品书封打开目录，沿用上节连续两个 6 秒窗口各不超过 65,536 字节的条件。窗口间隙计入后一窗，达标后重新核实目录和进程，再记录操作前间隙和正式窗口的应用 UID 增量。

| 轮次 | 操作 | 达标窗数 | 达标至正式窗口间隙（秒／收发字节） | 正式窗口接收字节 | 正式窗口发送字节 | 窗口内画面 |
| ---: | --- | ---: | --- | ---: | ---: | --- |
| 1 | 返回 | 7 | 3.999／204 | 783 | 538 | 原书封 |
| 2 | 点选第 2 章 | 10 | 3.986／406 | 11,351,404 | 287,385 | 版本提示 |
| 3 | 点选第 2 章 | 9 | 3.238／1,393 | 19,091,519 | 108,164 | 版本提示 |
| 4 | 返回 | 7 | 3.879／2,710 | 15,046 | 1,254 | 原书封 |

四次操作分别在不同的新进程中完成。两次返回后仍在该轮的阅读页和 PID，目录行消失，书名及“左滑开始阅读”重新可见，未见版本提示。两张窗口内截图的书名区域均与本轮打开目录前逐像素一致，和打开目录时的同一区域不同。两次点选后的提示文字像素均与已验证的版本提示一致。主进程分别在点选后 182、155 ms 记录第 2 章的索引与编号，两次返回的操作窗口中都有主进程日志，均未见该条选章记录。四张截图分别在操作开始后 2651、2548、2520、2596 ms 内采完。

另有三次冷启动在正式操作前结束。第 2 轮首次尝试及第 4 轮首次重试各等满 18 个窗口仍未达标。第 4 轮最初尝试完成 5 窗后，第 6 窗的 ADB shell 以状态码 1 退出，未保留设备端标准错误。随后 ADB 复查显示设备在线。各次重试均从冷启动重新计数，上表仅列实际执行操作的窗口。

在这四次有效操作中，两次收起目录回到书封都没有出现选章后观察到的大额接收量，选章后的接收量也有明显波动。计数覆盖整个应用 UID，无法分配到具体请求，实际章节响应码仍未取得。

本地采集目录为 `back_chapter_traffic_20261201_051119`。41 份本地文件的清单 `manifest.sha256` 的 SHA-256 为 `2054d60444f4ef862f71896a33624d35eacf698e5b08d012465e583f8efb85e4`。使用 `verify_reader_quiet_traffic.py <采集目录> --control back` 复算窗口与间隙计数、截图摘要及像素、选章日志和重试记录。省略控制参数可复算上一组静置对照。[离线校验器](../platforms/bytedance/tomato/python/verify_reader_quiet_traffic.py)

### 2026-12-01 首次点选第 2 章后版本提示的画面与日志时序

`Sample verified`。同一云手机主用户和同一安装包上两次独立冷启动，从书封进入目录。沿用上节的低流量条件，两轮分别在第 8、18 个窗口达标。设备点选第 2 章后连续采集五张截图，每张采集的起止时刻和日志均使用设备时钟。两轮操作前的第 2 章行与上节已核实章节编号的目录行 RGB 像素一致，点击均落在行中心。操作后仍在同一阅读进程的阅读页，能读取显示版本提示的文本节点。

| 观测（相对点击开始，毫秒） | 第一次冷启动 | 第二次冷启动 |
| --- | ---: | ---: |
| 创建 `FullResponse` 适配器 | 156 | 187 |
| 主进程记录目标章节编号 | 未见 | 221 |
| 第一帧采集区间，提示文字像素未匹配 | 53 至 463 | 88 至 525 |
| 第二帧采集区间，提示文字像素匹配 | 480 至 850 | 535 至 899 |
| UID 日志窗口长度／记录数 | 8265 毫秒／131 条 | 8055 毫秒／45 条 |

两轮从第二帧到第五帧均匹配已验证的提示文字区域。850、899 毫秒分别是两轮确认提示可见的时间上界。第一轮另在 455 毫秒记录创建 `BatchFullResponse` 适配器。两轮均有 `KmpNetworkManager, reportOK` 日志，其中没有章节编号、HTTP 状态或业务码。创建适配器的日志只给出模型名。两个窗口的 UID 日志中均未见独立的数值 `110` 或字符串 `ILLEGAL_ACCESS`。

对上节四个正式窗口使用相同的事件匹配规则。两次点选分别在 151、133 毫秒创建 `FullResponse` 适配器，在 272、251 毫秒创建 `BatchFullResponse` 适配器。两次返回窗口各有 10 条主进程日志，均未见这两类记录。上节第 3 轮下载器报 `ERR_TTNET_APP_TIMED_OUT` 时距点击 5182 毫秒，比该轮已拍到版本提示的截图完成时刻晚 2662 毫秒。这条错误无法解释该轮提示的首次出现。此次选章的章节响应码仍未知。

本地目录 `chapter_tap_frames_20261201_150209` 和 `chapter_tap_frames_20261201_150600` 各保存了目录截图、五帧画面、逐帧时间与图像摘要、目录流量基线和应用日志。两份 `sequence.json` 的 SHA-256 分别为 `46249cf1d84b9a99cdcdafad400d52431769328beb39b8e8621a4368ae441819`、`ef43122570d2579815e78046e09731d63542f8f3215edbf920dce5a94983ce54`。两份 `reader.log` 的 SHA-256 分别为 `63cc78ac6ba58113edd3518948829cd1185765b8287905471fbdd0c12b8b9267`、`4c978f359f3d029c5d3286c4e9496afc7e365c89eed7ce1a572a5aee3e5d7d70`。[时序复算脚本](../platforms/bytedance/tomato/python/reader_chapter_timeline.py)

### 2026-12-01 第 2 章正常显示、首次提示与同进程重选时的适配器日志

`Sample verified`。对此前已用官网正文核对过的工作资料样本，以及同一 APK 的主用户样本，按点击开始后的前 2000 毫秒重新统计。另在云手机主用户冷启动一次，从书封点选同一作品第 2 章，随后在同一阅读活动实例再次打开目录并重选。四个窗口都要求主进程日志覆盖起点之前和终点之后。仅匹配 `BaseAdapterFactory` 明确写出为对应模型创建适配器的行。

| 采集条件 | 点击后的画面 | 前两秒主进程记录数 | FullResponse（毫秒） | BatchFullResponse（毫秒） |
| --- | --- | ---: | --- | --- |
| 既有工作资料，书封选章 | 第 2 章正文 | 171 | 144、275 | 479 |
| 既有主用户，提示页重选 | 版本提示 | 31 | 未见 | 未见 |
| 本轮主用户，冷启动后从书封选章 | 版本提示 | 46 | 137 | 247 |
| 本轮主用户，同进程重选 | 版本提示 | 2 | 未见 | 未见 |

工作资料和主用户冷启动首次选章均出现两个模型的适配器创建记录，画面分别为正文与提示，因此这些记录不能判定章节加载结果。本轮重选前目录下已有提示节点。重选后 75 毫秒记录目标章节编号，页面的提示文字像素与首次点选一致，两次界面树中的阅读活动实例及提示文本控件标识也相同。这组证据只确认原有提示在重选后仍可见，未取得新的章节响应。

本轮完整采集目录为 `chapter_repeat_pair_20261201_151933`，主日志 SHA-256 为 `5bffe69437b57d4f155b95a131b8f954292c55e4cbb151d552ee47cfd8517681`。首次、重选后截图的 SHA-256 分别为 `b95edc296c2cff314d5ac033de6a74085b12267e24fcda3cd8f9ed5aa04bcd15`、`166b53ce56bfe0603e07051e730966c44cfab21b058c628da92a505c5b97f3b5`。另一次较早尝试已执行两次点选，在重选后的前台与进程联合核验处中断，未取得最终截图，未纳入表格。运行 `compare_reader_chapter_logs.py <工作资料对照目录> --repeat-pair <本轮完整目录>` 可复算。[离线比对脚本](../platforms/bytedance/tomato/python/compare_reader_chapter_logs.py)

### 2026-12-01 同一主用户从两部作品的书封进入第 2 章

`Sample verified`。在同一台 Android 13 云手机的主用户上，使用同一份 7.2.5.32 安装包，先测历史记录里的另一部连载作品《锦衣夜行九万里》，再测原作品《凡人修仙，炼气长生（叩问仙缘）》。每次独立冷启动，按书架、历史、书封、目录的顺序导航。核对书封和目录书名、点击前可见的章节行以及其中心坐标。每次点选后两次读取文本节点和截图，阅读页和该轮主进程保持一致。

| 作品与章节 | 点击后主进程记录索引 1 的时刻 | 章节编号 | 两张提示截图的完成时刻（距点击） |
| --- | ---: | --- | --- |
| 《锦衣夜行九万里》第 2 章《公子醒了》 | 152 毫秒 | `7413612654951924249` | 5.474 秒、17.541 秒 |
| 《凡人修仙，炼气长生》第 2 章《三娃子之死》 | 146 毫秒 | `7400646995532055065` | 1.392 秒、5.695 秒 |

两轮的书封和目录截图都没有匹配到已核实的版本提示文字像素。四张选章后截图均在同一区域匹配到该提示，界面树的 `d8u` 节点均显示“当前版本不安全，请到正规应用市场下载”。两部作品均复现了问题。本次没有直接取得章节响应，无法判断两次提示的服务端原因是否相同。截图完成时刻含 ADB 传输耗时，只给出提示可见的时间上界。

本地采集目录为 `reader_book_pair_20261201_152925`。`other` 与 `original` 两轮的 `trial.json` SHA-256 分别为 `f3b1e078c05ccd2ac2b3ab2fd3ba4c2456a96449fa6416c58016c341408f72ee`、`c611cdc51d12c5dfbe04b7ca8253f89613048969946d6d0bb702d34d8a13cb51`，对应应用日志为 `e8a8badf7ab2dd94d70caf6490a9f7fedc14ae54cf6e93ec83c999a15eb6e310`、`f6de8db7ac2036905c48dfdb704ffa014c62892523b394b74c084090c869b042`。运行 `verify_reader_book_pair.py <采集目录>` 可核对八张截图摘要及提示区域、点选坐标、时间顺序和章节日志。[离线校验器](../platforms/bytedance/tomato/python/verify_reader_book_pair.py)

### 2026-12-01 云手机浏览器与客户端打开两部作品的第 2 章

`Sample verified`。在同一台 Android 13 云手机的主用户上，先用 Via 打开《公子醒了》的官网公开链接，再冷启动番茄阅读 7.2.5.32，从书架历史进入同书目录并点选第 2 章。随后对《三娃子之死》重复这两个步骤。两次网页截图均显示章名和多段正文。浏览器无障碍树提供页面标题，正文由截图直接核对。

| 章节 | Via 官网页面 | 客户端点击至目标章节日志 | 客户端首次拍到的画面 |
| --- | --- | ---: | --- |
| 《锦衣夜行九万里》第 2 章《公子醒了》 | 章名及正文可见 | 159 毫秒 | 版本提示，截图于点击后 1223 毫秒完成 |
| 《凡人修仙，炼气长生》第 2 章《三娃子之死》 | 章名及正文可见，网页书名为《凡人修仙之问道长生》 | 142 毫秒 | 版本提示，截图于点击后 1281 毫秒完成 |

两次客户端主进程记录的章节编号分别为 `7413612654951924249`、`7400646995532055065`，与各自发送给 Via 的官方公开链接一致。每章均有两张客户端选章后截图和两次界面节点核验，提示文字一致。两次官网访问的实际 HTTP 状态和客户端的章节业务码均未采集。[《公子醒了》官网](https://fanqienovel.com/reader/7413612654951924249) · [《三娃子之死》官网](https://fanqienovel.com/reader/7400646995532055065)

本地采集目录为 `reader_web_client_pair_20261201_154146`。按上表顺序，浏览器截图 SHA-256 分别为 `b78011c480ad1326a5a240828062090e5a5c60d948a6a6d976f509f49c87b47a`、`d6e59b9a38ab801916ffc6c6b3ac694508342eb8f6ade9205737a54c4e7604c3`。使用 `verify_reader_book_pair.py <采集目录> --with-browser` 核验两次网页打开记录、浏览器标题及截图摘要、客户端选章日志和提示区域。正文内容的核验来自保留的浏览器原图。[离线校验器](../platforms/bytedance/tomato/python/verify_reader_book_pair.py)

### 2026-12-01 官网新版、旧版归档与云手机现装包的签名轮换记录

`Sample verified`。用 Android Build Tools 35.0.0 的 apksig 分别对三份 APK 验签，每次将最低与最高检查平台固定为同一 API 级别。共九次验证通过。下表用证书 DER 的 SHA-256 前八位标记签名者，箭头表示 APK 中通过验证的证书轮换顺序。

| 样本 | API 27 有效签名者（v2） | API 28、33 有效签名者（v3） | API 28、33 轮换记录 |
| --- | --- | --- | --- |
| 官方签名旧版归档 7.2.5.32 | `c6bbd352` | `1a5a8913` | `c6bbd352` → `1a5a8913` |
| 官网下载 7.4.7.32 | `c6bbd352` | `1a5a8913` | `c6bbd352` → `1a5a8913` |
| 云手机现装 7.2.5.32 留样 | `dad61dc4` | `dad61dc4` | 未含轮换记录 |

本轮直接读取 Android 13 主用户的包管理记录。云手机现装 APK 的整包 SHA-256 与离线留样一致。旧签名 API、当前签名者和签名历史均只返回同一张 857 字节证书，指纹为 `dad61dc4e25b467f7e723d36887f1dd740fa5c3d6ad1a70115ba54794d8df248`。10 月 31 日保存的官方旧版设备记录则列出两张 921 字节证书，与本次两个官方签名样本的轮换顺序一致。包管理器还报告云手机安装源为 `installer=null`、`packageSource=0`，没有给出可辨识的应用市场。此前同一云手机 APK 曾在工作资料成功显示同章正文，因此签名差异本身不足以解释主用户提示。

本地目录为 `reader_signer_history_20261201_155944`。九行验签输出 `verification.txt` 的 SHA-256 为 `cb6ca9ae956a4f314ac5341da12c4317a000fdcb972d30b3010c399b0f652afa`，本轮设备记录 `android_identity.json` 为 `3acb286af762428d4eef3e8a73fe50c913262cb6b65d240dc4f391dc36bf9dcf`。使用 JDK 17 执行 `java --class-path <apksigner.jar> ReadApkSignerHistory.java <APK路径...>` 可复算。[只读验签程序](../platforms/bytedance/tomato/python/android/ReadApkSignerHistory.java) · [官方旧版设备记录](../platforms/bytedance/tomato/evidence/vm9_package_identity_control_20261031.json)

### 2026-12-01 同进程读本地正文后，在新的在线阅读页重开第 2 章

`Sample verified`。在 Android 13 云手机主用户上冷启动现装 7.2.5.32，从书架历史进入原书书封并点选第 2 章《三娃子之死》。出现版本提示后打开此前的 150 行自制 TXT，向后翻一页，再退回第一页。退出本地阅读页，从书架历史重新进入同书书封，再点选同章。七次页面采集使用同一主进程，第一次在线、本地、第二次在线分别对应三个不同的前台阅读活动实例。

| 阶段 | 采集结果 |
| --- | --- |
| 第一次在线选章 | 书封上可见“左滑开始阅读”。点选后出现版本提示，主进程在点击后 157 毫秒写出该章编号。 |
| 本地第一页、第二页、退回第一页 | 三次正文区域逐像素匹配 11 月 30 日核实的对应页；前两页内容不同，第一次与退回后的整张 PNG 也相同。 |
| 第二次在线选章 | 新建的阅读页先显示书封。再次点选后出现相同的版本提示。前两秒的 52 条主进程记录中未见该章编号，点击时的目录文本、节点边界及行像素均核对为《三娃子之死》。 |

两次选章后的提示文字像素均匹配已核实样本。在这次运行中，阅读进程可以显示本地正文并翻页，离开本地书重新进入在线书仍能复现提示，未采集章节响应码。

首次试采发现，系统同时保留两个同名阅读页时，原采集器会取到列表中排在前面的后台实例。已将实例选择改为匹配 `topResumedActivity` 的活动标识、组件和 PID，截图后复查标识；本节数据均取自修正后的完整重跑。首次试采不作为控件证据。完整采集目录为 `reader_local_roundtrip_20261201_161827`。在线前后两份日志的 SHA-256 为 `c5f42493a8084c182cd82ee52ae7219cbe7340ac945146ff665b8afd44bd762a`、`8a996a964ff00a3e0b78fd2865811505472a2e9df595fc501103e96fe0969fa5`。运行 `verify_reader_local_roundtrip.py <采集目录>` 可复算。[离线校验器](../platforms/bytedance/tomato/python/verify_reader_local_roundtrip.py)

### 2026-12-01 版本提示出现前后的设备时间与官网连通性

`Sample verified`。在同一台 Android 13 云手机主用户冷启动番茄阅读 7.2.5.32，从书封打开《三娃子之死》的目录。在点击前及第二张提示截图核验后，各读取 Android 默认网络的能力标记和系统授时记录，并用设备自带的 curl 向该章官网公开页发出 HTTPS HEAD 请求。两次均启用 TLS 证书校验，请求头要求缓存重新验证，响应均为 HTTP 200，未见 Age 字段。两次系统快照中，默认网络均具有 `INTERNET` 和 `VALIDATED` 能力。

| 采样时点 | 官网请求耗时 | 设备时钟减官网 Date 的估计范围 | 设备时钟减 Android 网络授时外推值 |
| --- | ---: | ---: | ---: |
| 点击前 | 299 毫秒 | −874 至 +425 毫秒 | +4 毫秒 |
| 提示核验后 | 252 毫秒 | −955 至 +297 毫秒 | +5 毫秒 |

官网偏差估计假定 Date 在本次请求处理期间生成。以设备发出请求前、完成请求后的两个时间戳包住该区间，并为 HTTP 日期的整秒精度保留一秒余量。Android 开启了自动授时，两次读取的是同一条约 15 小时 23 分钟前的网络授时建议。用系统开机经过时间将建议外推至采样时刻，表中毫秒级的差值描述系统时钟与该历史建议的一致程度。

点击后 165 毫秒，客户端主进程日志记录目标章节编号。点击后 1450 和 5743 毫秒完成的两张截图均显示版本提示。这次复现前后未见设备大幅错时或持续整机断网的迹象。官网公开页的响应由 shell 发起，客户端章节请求的连通性和业务响应码仍未知。一次较早尝试在点击前的目录状态与 PID 联合检查处中断，未纳入表格。

本地采集目录为 `reader_clock_control_20261201_163648`。前后两份采样记录的 SHA-256 分别为 `d92c0822acd1db53f664996d6508f457229b7e6eec6fc54b25c617c20f28b176`、`de4d389cc12dfe7397f98cb350a2b796ba5fd1f8f91818e28b62fae3880d5fb6`，`trial.json` 为 `fec1b1460fd83ac091d96dfba665fe131e9a1de72db4b8ac567b4abc9a040650`。使用 `verify_reader_clock_control.py <采集目录>` 可复算时钟范围、授时差值、选章事件和提示画面。[离线校验器](../platforms/bytedance/tomato/python/verify_reader_clock_control.py)

### 2026-12-01 业务码 110 的历史响应与《三娃子之死》的章节归属

`Sample verified`。按已归档 SHA-256 核对三份历史 JSONL 原件，逐行解析后检查其中是否明确保存了《三娃子之死》的章名或章节编号 `7400646995532055065`，并与上节已核实选章的 12 月 1 日运行对照。

| 样本 | 原始记录能确认的内容 | 与目标章节的关联 |
| --- | --- | --- |
| 10 月 31 日 | HTTP 200、业务码 110 所在的响应类型是 `com.dragon.read.pbrpc.BookstoreTabResponse`。同一采集另有被归类为 `ILLEGAL_ACCESS` 的异常。 | 该响应属于书城标签页。 |
| 11 月 17 日 | 同线程、同一解码编号的序号 471、472、473 分别在输入、解码结果及阅读页消费处记录 110。配套终态 XML 的提示节点和截图吻合。 | JSONL 及终态 XML 中均未见目标章名或编号。 |
| 11 月 18 日 | 阅读采集的 HTTP 200 与消费端 110 有同一解码编号，后者的记录顺序在前者之后。 | JSONL 中未见目标章名或编号。 |
| 12 月 1 日 | 点选后 165 毫秒记录了目标章节编号，随后两张图均显示版本提示。从点击至末张截图完成的 5743 毫秒内，共有 64 条带时间戳的 UID 日志。 | 选章明确；此窗口未见独立数值 `110` 或 `ILLEGAL_ACCESS` 字符串。 |

11 月 17 日的终态截图为 1080 × 1728，按同份 XML 的控件边界 `[207,982][873,1034]` 取 RGB 像素。摘要为 `bb0f51cdb5eff743a81a4cafb5fe9152b0fc6775f1b9762b645b50caa1e2b281`，与 12 月 1 日两张图的版本提示文字逐像素一致。这能确认用户看到的是同一句提示，仍缺少将《三娃子之死》的具体请求与业务码 110 关联起来的同次运行记录。

在归档仓库中运行 `python -B platforms/bytedance/tomato/python/verify_reader_response_attribution.py ..`，可从留在本地的四次采集复算以上结果。[离线校验器](../platforms/bytedance/tomato/python/verify_reader_response_attribution.py)

### 2026-12-01 跨屏幕高度核对 110 阅读提示的完整插图

`Sample verified`。11 月 17 日的阅读采集记录到业务码 110，终态截图为 1080 × 1728。12 月 1 日在完成《三娃子之死》时间与连通性对照的同一主进程补采当前提示截图，分辨率为 1080 × 2340。补采截图前后的界面树相同，前台阅读活动实例、PID 和两个控件的边界也分别一致。两次采集的插图控件均为 357 × 357，左上角从 (361,576) 移到 (361,780)。按各自界面树裁剪，两个完整 RGB 区域的 127,449 个像素全部相同，SHA-256 均为 `1d543119379ee903ebb1a9c13e2f06196b296baa4b890353d9802ce107d5b4d0`。

沿用 11 月 30 日的四套插图及当时拟合的缩放，在控件内相同的 1347 个点计算误差。下表数值为每个 RGB 通道的平均绝对误差，0 表示完全匹配。12 月点选后的两帧沿用同一布局下补采时测得的边界。

| 画面 | 空箱 empty | 下架 book_removed | 审核 chapter_under_review | 网络不可用 network_unavailable |
| --- | ---: | ---: | ---: | ---: |
| 11 月 17 日终态、12 月 1 日补采（两图结果一致） | 3.703 | 53.463 | 69.424 | 54.554 |
| 12 月 1 日点选后 1450 毫秒采完的帧 | 3.946 | 53.536 | 69.585 | 54.796 |
| 12 月 1 日点选后 5743 毫秒采完的帧 | 9.108 | 55.873 | 73.382 | 59.842 |

结合两帧中已核实的提示文字，这组画面支持所分析的 7.2.5.32 阅读页进入了选择空箱插图的 `110` 分支。`101004` 分支即使携带相同文字，在该方法中也会选下架插图。11 月样本的章节身份及 12 月目标章节的实际业务响应码仍未关联。另以首次加载尚未出现提示的帧复算，空箱候选的误差为 63.285。

补采目录为 `reader_warning_layout_20261201_165858`，截图 SHA-256 为 `bbda265b6912588762309ba1b65ba94eb3dbb4e92c1dcf0ea278c2e51a342056`，两份 XML 的 SHA-256 均为 `ef14751fb4b43385900d5f51eb101cbda0914bbb9b272fed247a900da31ffa81`。使用 `compare_reader_error_art.py <APK> <截图> --ui-xml <界面树>` 可按控件边界复算，原有固定布局调用同样可用。[插图比对脚本](../platforms/bytedance/tomato/python/compare_reader_error_art.py)

### 2026-12-01 阅读页“举报与反馈”能否显示本次章节错误码

`Sample verified`。在云手机主用户的 7.2.5.32 阅读页，确认屏幕仅显示“当前版本不安全，请到正规应用市场下载”。打开阅读工具栏右上角三点菜单，书名为《凡人修仙，炼气长生（叩问仙缘）》。横滑底部操作列表后出现“举报与反馈”。打开该表单，选择“内容质量反馈”中的“章节缺失错乱”，未填写描述，未点击提交。

选中前后各有 40 个应用节点、20 个非空文本和一个描述输入框。所选项目的 selected 属性从 false 变为 true，表单可见文字及顺序相同。表单没有显示章名、章节编号、请求编号或业务错误码。返回并收起工具栏后，整张报错截图与操作前的 SHA-256 相同。此观察仅覆盖书籍菜单中这个表单的可见内容，客户端请求实际收到的业务码仍未知。

八个阶段的截图、界面树及设备时间保存在本地 `reader_feedback_20261201_170712`。选中前后表单截图 SHA-256 分别为 `4f26befb0a0a88230b39655ded457a917a68ae8be1bcb841d89266e905fa804a`、`c921abe997fada9b8ffc5e05a079ea20a128ab36218827c42260b5147eec1a1b`。运行 `verify_reader_feedback_form.py <采集目录>` 可复核文件摘要、进程、选中状态和退出后的画面，并列出表单的全部可见文本。[离线校验器](../platforms/bytedance/tomato/python/verify_reader_feedback_form.py)

### 2026-12-01 用 Perfetto 对齐《三娃子之死》的选章、帧事件与报错截图

`Sample verified`。在 Android 13 云手机的主用户冷启动 7.2.5.32，从书封目录点选第 2 章。Perfetto 配置了 android.log、SurfaceFlinger 帧时间线和面向该应用的 ftrace 标记。设备本地记录 48 秒，日志与帧数据分用两个缓冲区，合计 6 MiB。首尾两条控制日志分别落在点击前 749 毫秒、点击后 9933 毫秒，覆盖点击和两张提示截图。

| 记录 | 距点击开始 |
| --- | ---: |
| Perfetto 的 Android 日志与单独采集的 logcat 均记录章节索引 1、编号 `7400646995532055065` | 409 毫秒 |
| 第一张版本提示截图采完 | 2687 毫秒 |
| 第二张版本提示截图采完 | 6777 毫秒 |

在点击至第二张图采完的窗口内，按阅读进程 PID 和阅读页图层核对到 394 个实际 Surface 帧开始事件。画面内容由截图及提示文本节点确认。Perfetto 为阅读主进程保留了 207 条指定标签的日志，另一路 logcat 有 256 条带时间戳的应用 UID 日志。两路已保存的日志均未见独立数值 `110` 或 `ILLEGAL_ACCESS`。Perfetto 未提供 ftrace 事件包，统计中有 1 个被丢弃的数据块、0 个无效包。这次记录确认了选章与提示画面，章节请求的业务码仍未知。

另有两次尝试在点击前停止，分别因设备不接受日志配置名和启动时存在多个同名 PID。驱动现按系统记录的前台活动实例消解 PID 歧义。一次 24 秒试采完成选章，但 Perfetto 缺少结束标记，未计入本表。完整跟踪保存在 `reader_perfetto_chapter_20261201_173336/chapter.pftrace`，设备和主机计算的 SHA-256 均为 `a1f4701eaaba3bffa48ef5512620acdf7767a8cd0e620c6e91986e52138a08c7`。校验器使用 Python 包 `perfetto==0.16.0` 的 Android 帧事件定义，可运行 `verify_reader_perfetto_chapter.py <采集目录>` 复算。[离线校验器](../platforms/bytedance/tomato/python/verify_reader_perfetto_chapter.py)

### 2026-12-01 云手机 Perfetto 的标记与调度事件对照

`Sample verified`。为解释上节缺少 ftrace 包，在同一台 Android 13 云手机主用户上单独运行 shell 对照。每次均确认 Perfetto 已启动，用两条 Android 日志标记操作区间，向 tracefs 写入带唯一名称的起始标记和结束标记，在两次写入之间休眠四次。每组两次写入都返回成功，采集中 `tracing_on` 和 `options/markers` 均为 1。两组复测均在 10 秒采集中分段写文件，结束后所查的 tracefs 开关恢复至采集前的值。

| 采集配置 | shell 自愿切换计数增量 | 整份跟踪中命名标记数 | 整份跟踪调度事件数 | 两条日志标记间的调度事件数 |
| --- | ---: | ---: | ---: | ---: |
| 仅请求 print | 9 | 0 | 0 | 0 |
| 请求 print 和 sched_switch | 9 | 0 | 25,052 | 1,860 |
| 再次仅请求 print，并记录 shell 所在 CPU | 10 | 0 | 0 | 0 |

第二组的操作窗口约为 708 毫秒。1,860 条调度事件中没有一条的切出或切入 PID 与测试 shell 的 PID 相同。独立补采中，`/proc/<shell-pid>/status` 的允许 CPU 为 220–223，同一进程在标记操作前后的 `stat` 读数分别为 222、223。Perfetto 的 ftrace 每 CPU 统计只列出 0–3。尚未建立两套编号的映射，也未确定标记缺失的具体原因。三份正式跟踪的缓冲区覆盖数均为零，每份跟踪的最终统计均报告丢弃 2 个数据块。

正式调度跟踪中，按事件包的 CPU 编号 0、1、2、3 分组各有 1,656、286、19,394、3,716 条切换事件。各组 PID 0 的线程名分别为 `swapper/0`、`swapper/1`、`swapper/2`、`swapper/3`。校验器逐条检查实时时钟与开机时钟的偏移范围，正式样本的偏移跨度为 260 纳秒，没有事件因这段偏差而改变窗口归属。

18:04 的独立 ADB 采样在同一个 shell 中读取系统和进程信息。sysfs 的 `cpu/online` 和 `cpu/present` 都返回 `0-3`，`getconf _NPROCESSORS_ONLN` 返回 4。`/proc/$$/status` 的 `Cpus_allowed_list` 是 `220-223`，`/proc/$$/stat` 的第 39 项为 220。tracefs 的 `per_cpu` 下可以看到这两组编号的目录。此次采样确认了同一时刻系统和进程显示的编号范围不同，目录可见性不足以确定 Perfetto 读取了哪些目录。主机记录为 `ftrace_cpu_view_20261201_180456/cpu_view.txt`，SHA-256 为 `0484f256e201123c7240a956d8f73cf4d4569323dae112247e3330eaa0fc2327`。

首次试采沿用 2 MiB 调度环形缓冲区，发生 12 次块覆盖；最早保留下来的调度事件已在开始标记后 2.165 秒，超出约 0.712 秒的操作区间，故未用于表中窗口计数。这些结果说明云手机可以产出内核调度事件，但上节没有 ftrace 切片这一现象无法证明阅读器没有执行相应操作，也无法据此补出章节响应码。

两组正式对照保存在 `ftrace_control_20261201_175330/{print,switch}`，补采在 `ftrace_control_20261201_175638/print`。对应跟踪文件 SHA-256 依次为 `45f002132fe2cc72f21a7d1c56bbee0ecfaff0e43407a25e72d1ff842849a545`、`3a11d4c767c8b4eadd468bd407d92a14a3cdadf88a28b87dc1bb27dc3335f799` 及 `035530bd6b48bd1ce1fe0f981bcc4a4e89c253c48dd64f93582e03c5d1a63849`。使用 `perfetto==0.16.0` 运行 `verify_ftrace_control.py <采集子目录...>` 可核对设备文件摘要、控制区间、调度计数、覆盖情况及标记。[离线校验器](../platforms/bytedance/tomato/python/verify_ftrace_control.py)

### 2026-12-01 选章时前台阅读主线程获得的 CPU 时间

`Sample verified`。云手机的 simpleperf 拒绝了 `task-clock` 事件。改用[主线程采样脚本](../platforms/bytedance/tomato/sample_main_thread.sh)的 `--pid PID PROCESS [SAMPLES]` 参数读取指定主线程的 procfs 计数，采样前核对进程名。在同一设备上以 shell 休眠、执行 16,000 次整数自增、再休眠作对照。6 次采样覆盖 5.17 秒，相邻读数的运行时间增量分别为 0、91.934、0、0、0 毫秒。

从主用户冷启动阅读器，经书架历史进入书封目录，点选“第2章 三娃子之死”。采样在点击前开始，目录与点击后两次页面检查均核对了前台阅读活动的 PID。18 个主线程样本的 PID 和启动时钟滴答一致。首末样本相距 17.66 秒，累计运行时间增加 933.384 毫秒。17 个间隔均有增长，虽每次取样瞬间的线程状态均为 S。运行队列等待计数不可用。该读数包含整个采样窗口内的主线程工作，无法区分函数或确定回调序号。

点击后 6.460 秒和 23.979 秒采完的两张截图中，提示文字区域的 RGB 摘要均与此前核对的版本提示相同。从点击到第二张图采完共保留 57 条阅读主进程日志，未见章节编号 `7400646995532055065`、独立数值 `110` 或 `ILLEGAL_ACCESS`。本次章名来自拍下的目录及所选行。章节业务响应码仍未知。

采集目录为 `reader_mainthread_chapter_20261201_181938`。`shell.csv`、`reader.csv`、`trial.json`、`reader.log` 的 SHA-256 分别为 `7ed9e01cfe7cfc2ff12ba88e18cb9c9e95ce0ec7f3b8188719ff0da9c6e30f30`、`799e6b40d0eda5aa8c81905654d3afab308a7518ff86467d7ff4b69e0aa49f14`、`4e501e2beaedb4710fa334d59bcec96d7b46509e313ed512f81a91d615d05081`、`552d80385fe5805501f29869105d1938c7fb58dec78f80c4fa5f3ed72381d872`。可用各 CSV 首末行的 `runtime_ns` 差值复算运行时间。

### 2026-12-01 云手机检查更新后重选《三娃子之死》

`Sample verified`。从主用户的阅读页版本提示返回，打开“我的”侧栏右上角的设置，再进入“关于番茄”。界面显示 `Ver 7.2.5`，Android 包管理器报告 `versionName=7.2.5.32`、`versionCode=72532`。点击“检查更新”后，弹窗显示“番茄小说有新版本啦！”、下载并安装最新版本的说明，以及“现在升级”按钮。弹窗三段文字均未给出目标版本号。此前官网下载样本为 7.4.7.32，这次弹窗没有提供将两者关联起来的版本信息。

在设备端按点击前的时钟读数计时。分别在 211–895、1364–2035、3057–3769、5789–6464 毫秒采集四张图。以弹窗界面树给出的标题区域 `[233,874][846,932]` 和按钮区域 `[156,1273][923,1422]` 裁剪 RGB 像素，后三张在两处均与最终弹窗完全相同。第一张的两处均有差异。因此 2035 毫秒是本次确认完整标题与按钮可见的时间上界。

通过返回键关闭弹窗，再从书架历史进入同一本书，在目录点选“第2章 三娃子之死”。“关于番茄”和重选后的前台阅读活动属于同一 PID。实验前后设备上的 APK SHA-256 均为 `2aebb1e98f96f8f4f66e136c435a6b93b6576d849f836d3d6e2028e44cacb36b`。阅读页再次显示“当前版本不安全，请到正规应用市场下载”，该文字区域在实验前后的 RGB 摘要均为 `bb0f51cdb5eff743a81a4cafb5fe9152b0fc6775f1b9762b645b50caa1e2b281`。本次测到了检查更新和重选章节的界面结果，升级后的阅读行为及此次章节的业务响应码仍未知。

原始截图、设备时间、包信息及界面文字存于 `reader_about_20261201_182923`。“关于番茄”截图的 SHA-256 为 `96042ba38cee61fadcf4992b526ce8df5b34d8bcbe2a709d66ac71669aaf00e4`，最终更新弹窗为 `a49fcc6606e3c9c76b07e3108de1f72e6143e54a32e534c2206be4248390c36f`。

### 2026-12-01 “现在升级”下载的 Android 安装包

`Sample verified`。在 Android 13 云手机主用户从“检查更新”弹窗点击“现在升级”。一次复测在点击前后写入设备日志标记，四张截图均与弹窗关闭后的“关于番茄”画面逐像素一致。两条标记之间未记录系统安装活动启动。阅读器进程的 `UpdateHelper` 记录了更新通知被禁用，系统对该应用的 `POST_NOTIFICATION` 操作返回 `ignore`。

在另一次点击中，先记录应用外部文件目录 `files/update`，随后约每秒取样一次。以点击前的目录采样为零点，2.098 秒时首次采到 2,681,170 字节的 `update.apk.part.tp`，42.469 秒时采到 153,523,611 字节的 `update.apk.part`，下一次目录采样已看不到这两个名字。随后独立复测，在下载期间保持文件描述符打开。目录项消失后从最终的 `update.apk.part` 读出 153,523,611 字节。设备计算的 SHA-256 为 `c2d331411e770c8b0973e9426b86990ec3426440b311478c2fefcf6a45896236`。

拉回主机的完整 APK 与设备端 SHA-256 相同。Android Build Tools 35.0.0 的 `aapt2 dump badging` 给出包名 `com.dragon.read`、版本 `7.4.7.32`、版本码 `74732`。此前官网下载包的版本与它一致，大小为 150,523,119 字节，整包摘要不同。用归档的[验签程序](../platforms/bytedance/tomato/python/android/ReadApkSignerHistory.java)对下载包、官网包和现装包留样分别按 API 27、28、33 验签，九次均通过。下载包与官网包的 API 33 当前证书 SHA-256 均为 `1a5a89132e82ed5b9b2aa05cbf138b6a00096326cf90a1c17480aa0af1f0a163`，轮换历史均为 `c6bbd352…` → `1a5a8913…`。现装包只有证书 `dad61dc4…`，与下载包没有共同签名者，因此不满足 Android 常规覆盖升级的签名条件。

实验保留了现装 APK 和应用数据，再从目录点选“第2章 三娃子之死”，前台阅读页再次出现版本提示，设备上安装文件的摘要仍与原留样一致。未实际向包管理器提交替换安装，未取得安装错误码，也未测得 7.4.7.32 对该章的阅读结果。

本地采集目录为 `reader_update_action_20261201_184728`，目录轮询记录 `directory_poll.txt` 的 SHA-256 为 `0ca1f15bc585e012d936b2b5766959dd7c8d3a02ec24ce5d54c664af3e6211bd`。候选包的版本与各平台验签输出分别存于 `candidate_version.txt`、`candidate_signers.txt`，对照包的验签输出存于 `comparison_signers.txt`。

### 2026-12-01 升级包下载结束时的客户端解析与系统安装记录

`Sample verified`。在云手机主用户的“关于番茄”页点击“现在升级”，从点击前的日志标记跟踪至文件消失后。因传输超过首次轮询的时限，在同一次下载中接续采集。两段系统日志共享交接标记，两段目录采样重叠 19.519 秒。中途再次点击“检查更新”，两次查看仍是“关于番茄”页。整个标记窗口为 3223.303 秒，相邻目录采样的最长间隔为 1.177 秒。应用 UID 日志中有下载器超时记录，缺少将该请求归属到升级文件的标识。

开始标记后 3205.663 秒和 3205.666 秒，阅读主进程的 `PackageParser` 警告均指出正在读取应用更新目录中的 `update.apk.part`。同次下载的最终文件为 153,523,611 字节，通过打开的文件描述符在设备上复算的 SHA-256 与上节官方签名包一致。目录监听捕获到 `update.apk.part` 的删除事件，其后的连续空目录采样覆盖 16.378 秒。监听前后均在同一共享存储卷上记录到测试文件事件。删除事件没有提供执行删除者的 PID。

整个窗口内，系统日志中启动或恢复活动的记录数为零。窗口结束后打开 Android 应用信息页，同一路日志捕获到系统设置活动。前后两份 `dumpsys package installs` 输出逐字节一致，SHA-256 均为 `0251306ae9bd770171cee3501605d396aca9035b2bc0b11c0e0bfcb05ab99e86`。两次均有相同的 6 条历史会话，其他三类会话为空。这次能确认客户端进程解析了完整升级包，并观察到下载目录项随后被删除。未观察到系统安装器接手，也未取得客户端将删除归因于签名或 MD5 的运行记录。回到书架历史重选《三娃子之死》后再次显示原提示，现装 APK 哈希与实验前一致。

原始记录位于 `reader_update_completion_20261201_191600`。接续采集的 `app_continued.log` 摘要为 `211e4b6da8f49b9bd6df4f70b9916460e9b07c2a900762f2518cec5c8b495396`，`dir_events.txt` 摘要为 `abcaaa35b607e899fb736318098349f964ec0b6849969363066bb4c8544bbb80`。运行 `verify_reader_update_completion.py <采集目录>` 可复算各窗口、候选包解析记录、安装会话与活动对照。[离线校验器](../platforms/bytedance/tomato/python/verify_reader_update_completion.py)

### 2026-12-01 APK 解析后的“下载更新失败”通知

`Sample verified`。对照上节同一次运行的应用日志和云手机现装 7.2.5.32 的 APK 留样。以同一 PID 对 `update.apk.part` 的最后一条 `PackageParser` 日志为零点，238 毫秒时 `UpdateHelper` 尝试发送编号 2131832596 的通知。442 毫秒时依次尝试取消 2131832596、2131832595、2131832597，443 毫秒时尝试发送 2131832594。五条日志均明确记录通知已禁用。

现装 APK 的 SHA-256 与上节记录一致。其 `classes15.dex` 的 SHA-256 为 `281913a71c0d538c2c87cadf30c22040d1180fe9542fff4725dbf29b7179f8f2`。用 baksmali 2.5.2 核对 `com.ss.android.update.a0`：`S0()` 构造带 `notifyDownloadFail` 标签的通知，交给 `U0` 时使用编号 `0x7f112f12`（2131832594）。正文传给 `setContentText` 的值来自资源 `0x7f061cb6`，用 Android Build Tools 35.0.0 的 `aapt2 dump resources` 读到默认中文为“下载更新失败”。标题取应用提供的显示名称，应用上下文接口未提供时取空字符串。另两处构造点对应 2131832595（`notifyDownloadReady`）和 2131832597（`notifyUpdateAvail`）。`U0` 和取消方法分别写入与本次日志相同的发送、取消前缀。

由此可确认，完整更新包落盘并被客户端解析后，更新组件尝试向用户报告失败。通知未实际展示，日志中也没有更具体的失败原因。运行 `verify_reader_update_completion.py <采集目录>` 可复算 `disabled_notifications_after_parse`；以同一进程最后一次解析的日志时间为基准，保留同一毫秒内各条记录的顺序。[离线校验器](../platforms/bytedance/tomato/python/verify_reader_update_completion.py)

### 2026-12-01 在云手机上用两种文件名解析同一升级包

`Sample verified`。将上节下载的完整 APK 放入同一台 Android 13 云手机的 shell 临时目录，命名为 `update.apk.part`，再创建硬链接 `update.apk`。两个名字对应同一个 inode，大小均为 153,523,611 字节，设备端 SHA-256 与此前下载包一致。另取该文件开头 32 字节作为截断对照。

通过独立 shell 进程调用 `PackageManager.getPackageArchiveInfo`，分别使用 0、`GET_SIGNATURES` 和 `GET_SIGNING_CERTIFICATES` 三种标志。对两个完整文件名的六次查询均返回 `com.dragon.read`、版本 `7.4.7.32`、版本码 `74732`。旧式接口读出证书 `c6bbd352…`，新接口读出当前证书 `1a5a8913…` 和依次含这两张证书的轮换历史；与此前主机验签结果逐项一致。对截断文件的三次查询均返回空。另用原有的已安装包查询，读得版本 `7.2.5.32`、版本码 `72532`、当前证书 `dad61dc4…`。

这台设备的系统 API 可以从以 `.part` 结尾的完整文件中读取包信息及证书。实验使用 shell 可读目录，未观测阅读器进程在上次更新时实际获得的 API 返回值，也未确定它发出“下载更新失败”的具体条件。

本地记录位于 `reader_archive_parser_20261201_203240`。两个文件名对应的 JSON 输出逐字节相同，SHA-256 均为 `9f7ef017de12a8113da566734a2a22db0922e4f7c48a81683557d8030229486a`。采集命令新增 `--archive <设备上的绝对路径>`，可配合已有的 `--serial`、`--android-jar`、`--d8` 参数复测。[采集命令](../platforms/bytedance/tomato/python/capture_vm9_package_identity_android_20261031.py)

### 2026-12-01 手动更新的错误文字与临时文件删除对照

`Sample verified`。在云手机现装 7.2.5.32 的下载完成处理方法中，签名校验失败分支调用 `File.delete()`，随后以 `UpdateHelper` 标签输出 `sign check error`。它还会把错误写到 `app_update` 的 `download` 事件参数 `errorMsg`；应用埋点和 Android 日志是两个输出渠道。此前核对的 `checkBgDownloadApkValid: signature not match` 出自后台校验方法。两段已采集的 UID 日志中，解析最终文件的进程没有记录 `UpdateHelper: sign check error`。日志里出现 `errorMsg` 的一行属于网络下载重试组件，没有把错误归属到升级包签名。

在同一台 Android 13 云手机上，由 shell 进程在应用外部文件目录下创建独立临时子目录。每组先写入 3 字节的 `update.apk.part`，再用与真实下载相同参数的 toybox `inotifyd` 观察 Java 文件操作。每一组操作前后的测试文件删除事件均被捕获。

| Java 操作 | 方法返回值 | 操作后的普通文件 | 与升级文件有关的目录事件 |
| --- | --- | --- | --- |
| 改名为 `update.apk` | true | 仅目标文件存在 | `y update.apk` |
| 改名时目标位置已是目录 | false | 源文件仍在 | 无 |
| 删除 `update.apk.part` | true | 源、目标文件均不存在 | `d update.apk.part` |

真实下载的最后两条目录事件为 `y update.apk.part`、`d update.apk.part`，随后目录持续为空。其末条事件和最终文件状态都与删除对照一致。单次改名失败后源文件仍在，不能单独解释此次现象；后续清理、执行删除的进程和失败触发条件仍待同次运行记录确认。

云手机实测输出为 `reader_update_file_ops_20261201_210438/operations.txt`，SHA-256 为 `8f3839cde43b33b60884e1b1288648fce7039140f9275d6b48b59ccb10dc7ee4`。将对照程序编译成 DEX 后，以 `app_process /system/bin ObserveUpdateFileEvents /sdcard/Android/data/com.dragon.read/files` 运行，`CLASSPATH` 指向该 DEX。原下载的离线校验命令新增 `sign_check_errors_after_parse` 字段；对完整消息、日志标签和解析进程均作核对。[设备对照程序](../platforms/bytedance/tomato/python/android/ObserveUpdateFileEvents.java) · [离线校验器](../platforms/bytedance/tomato/python/verify_reader_update_completion.py)

### 2026-12-01 更新组件比较函数与 Android 证书结果的独立对照

`Sample verified`。在云手机 Android 13 主用户上，用一个无网络权限、独立 UID 的临时测试应用调用现装阅读器的归档签名比较函数。测试输入为现装的 7.2.5.32 和此前下载的官方 7.4.7.32。输入整包摘要分别与原记录中的 `2aebb1e9…` 和 `c2d33141…` 匹配。Android 对照值来自已安装包和归档文件的 `GET_SIGNATURES` 证书数组比较，证书与上次独立解析的记录逐项吻合。

| 查询顺序 | 归档输入 | Android 证书数组相等 | 独立进程调用客户端函数的返回值 |
| --- | --- | --- | --- |
| 第 1、4 次 | 现装 7.2.5.32 | true | true |
| 第 2、3 次 | 官方升级包 7.4.7.32 | false | true |

另与整包摘要为 `95889d1a…` 的官方旧版归档对照，两份 7.2.5.32 的更新流程和比较函数所在 DEX 分别逐字节一致。实验后确认临时测试应用已卸载。记录位于 `reader_update_signcheck_20261201_213206/results.json`，SHA-256 为 `6186964e01574c3fb55d7274c3c82defa796b4d2efc507425c3378731c24745e`。

本次独立调用没有复现比较函数对官方包返回 false 的情况。临时应用使用自己的进程和初始化状态。原先阅读器进程在下载结束时的函数返回值仍未取得；系统证书不匹配及其常规覆盖安装限制，不能单独确定那次“下载更新失败”的原因。

### 2026-12-01 用系统文件应用打开同一份官方升级包

`Sample verified`。在同一台 Android 13 云手机主用户上，将应用内下载的 7.4.7.32 留样复制到共享存储的 Download 目录，重新计算的设备端 SHA-256 为 `c2d331411e770c8b0973e9426b86990ec3426440b311478c2fefcf6a45896236`。通过系统下载列表 `ViewDownloadsActivity` 点选唯一文件名后，首次尝试始终采到列表。复测时再次点选，三次界面采样都仍在列表。随后经系统文件管理器 `FilesActivity` 打开同一目录，点选同一文件，依次采到 `com.android.packageinstaller/.InstallStaging` 和 `.PackageInstallerActivity`。

截图底层是带应用名“番茄免费小说”和“取消”“安装”按钮的安装框。其上另有“来历不明的应用很可能会损害您的手机和个人数据”提示，前景按钮为“取消”和“继续”，与无障碍树中的文字一致。使用返回键退出后，前台恢复至原阅读活动。操作前后，现装包均为 7.2.5.32，安装文件哈希和最后更新时间完全相同，DocumentsUI 的安装来源操作设置保持默认值。临时 APK 副本已删除。

这次手动打开文件证实系统安装器可以接收并识别该候选包。实验停在风险提示页，未提交安装，也没有产生可用于判断覆盖安装结果的错误码。此前阅读器自行下载同一包的运行中未观察到安装器启动；两次运行的入口不同。

完整采集在 `reader_installer_ui_20261201_220206`。截图 `prompt.png` 的 SHA-256 为 `2122ed0f9f2a902bd4955acf8dae683056a78175575de6ff0830edfe6e9cec87`，记录 `trial.json` 的摘要为 `88671f9b7e23c262dc99a58f50e355703b58ee461813795af6601f9b1cfc0022`。

### 2026-12-01 官方升级包与现装包的重启前安装验证

`Sample verified`。在同一台 Android 13 云手机主用户上，通过 ADB shell 向包管理器分别提交两份 APK，每次写入前均核实该会话已标为 `isStaged=true`。官方 7.4.7.32 为 153,523,611 字节，设备端 SHA-256 与此前的 `c2d33141…` 候选包相同。对照直接读取现装 7.2.5.32 的 `base.apk`，共 186,613,854 字节。两次写入返回的字节数均与输入大小一致。

两次提交均返回 `Success. Reboot device to apply staged session`。包管理器随后均报告 `isReady=true`、`isApplied=false`、`isFailed=false`，错误消息为空。每次均在重启前撤销会话并确认活动、待应用列表中已无该会话。设备启动计数在实验前后均为 4，现装版本、APK SHA-256 和最后更新时间相同。分阶段安装的重启前验证没有报签名错误；这次操作没有测量实际应用更新时的签名检查结果，也不能解释阅读器自行更新时的失败原因。

正式采集目录为 `reader_staged_update_20261201_223018`，原始 `trial.json` 的 SHA-256 为 `5c17e17533b06b2998b722b9953ef4ae203fb8bcc5c2b83990cfbb8595dd9bb9`。早先一次通过 ADB 标准输入写入提前遇到 EOF，该会话在提交前已撤销，未计入上述结果。

此外，本机 `dumpsys package installs` 中活动条目的标题为 `Active Session`，历史条目为 `Session`。已修正离线解析器，并从正式采集的 `during_upload.txt` 读出活动会话。用修正版复核此前阅读器自行更新时的两份快照，前后仍均有相同的 6 条历史会话和 0 条活动会话。[离线校验器](../platforms/bytedance/tomato/python/verify_reader_update_completion.py)

### 2026-12-01 官方升级包常规覆盖安装的最终错误码

`Sample verified`。在同一台 Android 13 云手机主用户上，以保留应用数据的常规更新模式（`-r`）将官方 7.4.7.32 提交给包管理器。设备临时副本的 SHA-256 匹配此前下载的 `c2d33141…`，现装 7.2.5.32 匹配 `2aebb1e9…`。会话成功写入全部 153,523,611 字节。提交命令退出码为 1，返回 `INSTALL_FAILED_UPDATE_INCOMPATIBLE`，错误消息明确指出 `com.dragon.read` 的现装签名和新版签名不匹配。同一会话的包管理器历史记录为 `isStaged=false`、`mFinalStatus=-7`，最终错误消息与提交响应一致。

设备上的临时副本已清理。操作前后，现装版本码均为 72532，安装文件哈希、最后更新时间和启动计数相同。上节的分阶段会话在重启前达到了 ready，本次常规会话实际得到最终拒绝。此前阅读器内自行更新的记录没有观察到安装器接手，因此本次系统错误码不能归给那次“下载更新失败”提示。

采集目录为 `reader_regular_update_20261201_225941`。`trial.json` 的 SHA-256 为 `59fa5d31afdc88e6dafd0af5ec4de908de717ae76a96a66a3dbabcb9c8a0068b`，对应的系统会话历史摘录 `session.txt` 为 `328605574d9cc281c9cf759e80e55a87c025f70a5134ed32f53871802c16ae46`。

### 2026-12-01 系统安装器“软件包冲突”提示与签名错误的对应关系

`Sample verified`。在云手机主用户的系统文件管理器打开官方升级包，设备侧 SHA-256 与前述 7.4.7.32 样本一致。点过来源提示的“继续”后，安装器显示“番茄免费小说”和“要更新此应用吗？”。点击“更新”后，前台活动变为 `com.android.packageinstaller/.InstallFailed`。终态截图与无障碍节点均显示“应用未安装：软件包与现有软件包存在冲突。”和“完成”。

比较打开文件前和失败页显示时的两份系统安装历史，只新增一个会话。该会话的原始安装器包名为 `com.android.packageinstaller`，`mCommitted=true`、`isStaged=false`、`mFinalStatus=-7`，最终消息指出 `com.dragon.read` 的现有签名与新版签名不匹配。因此此次系统界面的“软件包冲突”可直接对应到签名不匹配。此前应用内显示“下载更新失败”时没有记录到系统安装器启动，其原因仍待确认。

返回后前台恢复到原阅读活动，现装版本仍为 7.2.5.32，安装文件摘要和最后更新时间与打开文件前一致，临时 APK 已移除。采集目录为 `reader_installer_ui_20261201_233500`，终态截图 `result.png` 的 SHA-256 为 `23ca779738f01f85e8d38689e2a82c421368159ffc965c8a84d449825da0503e`，`trial.json` 的摘要为 `d7ca490c8ba306e917073cc9d571a90d87277dcc0baa3a119ba280be84583d9c`。

### 2026-12-01 应用内更新时 APK 删除与失败通知的先后

`Sample verified`。复核同一次应用内下载的 `reader_update_completion_20261201_191600`。以设备上主进程最后一条 APK 解析日志的显示时间为零点，+196 毫秒开始的目录轮询仍成功读到 `update.apk.part` 的大小 153,523,611 字节。+443 毫秒时，同一进程记录了尝试发送“下载更新失败”通知，通知已禁用。

首次未见该文件的轮询开始于 +1,247 毫秒，同一采集段的下一轮开始于 +2,267 毫秒。采集器在每轮检查前打印时间，时间戳截断至毫秒。结合目录监听中的删除事件，删除时刻相对于上述零点的保守区间为 `[196, 2268)` 毫秒。可以确认解析日志早于删除。失败通知日志落在区间内，删除与通知的先后、执行删除的进程及应用内失败原因仍未确定。

运行 `verify_reader_update_completion.py <采集目录>` 可从 `candidate_disappearance` 复算轮询边界和逐条日志的顺序。5 项回归测试覆盖毫秒边界、重叠采集段、缺失或歧义的删除事件等情况。原始采集的 20 个既有输出字段与修改前一致。[离线校验器](../platforms/bytedance/tomato/python/verify_reader_update_completion.py) · [回归测试](../platforms/bytedance/tomato/python/test_reader_update_completion.py)

### 2026-12-02 应用内升级包请求超时后的文件增长与失败通知分支

`Sample verified`。复核 `reader_update_completion_20261201_191600` 的两段应用日志。窗口内 3 条含 `ERR_TTNET_APP_TIMED_OUT` 的记录中，后两条的结构化请求详情明确指向名称带有 `fanqie_update_64_v7.4.7.32_` 的 APK。响应处理器与重试模块相隔 13 毫秒，进程、线程、下载任务标识、完整请求地址与跳转链均相同。请求方法为 GET，网络错误码为 -199。最早一条记录的请求路径没有这个更新包名称。

重试日志出现在窗口开始后 2,983.271 秒。随后同一段轮询中，`update.apk.part.tp` 从首次采到的 130,382,420 字节增至 153,468,928 字节，增加 23,086,508 字节。最终文件大小为 153,523,611 字节，摘要与此前保留的应用内升级包逐字节匹配。重试日志至最后一条 APK 解析日志相隔 222.395 秒，失败通知尝试又在后者 443 毫秒后出现。由此可确认升级包传输中发生过超时，且超时后临时文件继续增长至完整包出现。

核对现装样本的 `classes15.dex`（SHA-256 为 `281913a71c0d538c2c87cadf30c22040d1180fe9542fff4725dbf29b7179f8f2`），`com.ss.android.update.a0.y0(Message)` 按 `Message.what` 分派，值为 4 时依次取消 2131832596、2131832595、2131832597 三条通知，再调用 `S0()` 尝试发送“下载更新失败”。四步顺序及编号与采集一致。完成处理方法 `a0.S(...)` 中可见发送空消息 4 的调用点。本次日志没有记录进入该调用点的条件值，更新组件最终判定失败的原因仍待实测。

运行 `verify_reader_update_completion.py <采集目录>` 可复算 `update_apk_timeouts` 中的版本、错误码和同段采样的文件增量。文件消失或变小时结束统计。8 项离线回归通过。[离线校验器](../platforms/bytedance/tomato/python/verify_reader_update_completion.py) · [回归测试](../platforms/bytedance/tomato/python/test_reader_update_completion.py)

### 2026-12-02 云手机更新文件消失时的失败通知

`Sample verified`。在现装阅读器内四次点击“现在升级”。前两次没有采全文件消失与失败通知的时序。随后将观察记录直接写在设备上，第三次获得 59.845 毫秒的文件消失区间。第四次在最终文件出现后，以 Android shell 内置微秒时钟与阻塞等待采样，两次文件状态检查之间只等待约 2 毫秒。实际区间宽度由设备时间戳计算。

第四次运行的主进程在设备时间 `1796142863.145` 至 `.147`、`1796142863.602` 至 `.605` 两次记录解析同一 `update.apk.part`。随后同一进程依次取消三条通知，尝试发送编号 2131832594 的“下载更新失败”通知，通知已禁用。以该次发送日志的微秒时间戳为零点：

| 观测 | 设备时间（秒） | 相对发送日志（毫秒） |
| --- | --- | ---: |
| 最后一次确认普通文件存在，检查前取时 | 1796142864.050829 | −1.877 |
| 失败通知日志 | 1796142864.052706 | 0 |
| 第一次确认普通文件缺失，检查后取时 | 1796142864.057982 | +5.276 |

计入时间戳的微秒截断，文件消失的保守区间宽 7.154 毫秒。目录监听前后的控制文件均收到删除事件；这一次更新文件自身只记录到移入，随后轮询确认路径消失。该记录无法确定移除方式、执行者或移除与通知的先后。以前一轮的删除事件推断本次也执行了删除，证据仍不足。

原始采集为 `reader_update_completion_20261202_003225`。设备观察器的 `path_observer/observations.txt` 与 `path_observer/app.log` 摘要分别为 `9e6ef976392a373d60d8bae47f9e8eac2b785c9bdf985da5eaf5410657e01f1b`、`c5017345de60fbc0909da2ee55abccce8c9ed4823cdd477286387659bde23c2a`。常规窗口校验通过，安装器活动记录为零，前后会话快照逐字节相同。中间两轮的系统日志缺少结束标记，仅使用其局部观测。实验结束后已恢复原阅读页并清理设备采集目录。[设备观察器](../platforms/bytedance/tomato/python/android/observe_update_path.sh) · [窗口校验器](../platforms/bytedance/tomato/python/verify_reader_update_completion.py)

### 2026-12-02 同一升级包的单次查询与连续查询对照

`Sample verified`。将前述应用内下载的 `update.apk.part` 放在同一台 Android 13 云手机的 shell 临时目录，设备复算 SHA-256 为 `c2d331411e770c8b0973e9426b86990ec3426440b311478c2fefcf6a45896236`。在独立进程的同一线程，以开始和结束日志逐次标记四次 Android 包管理器查询。三次归档查询均使用 `GET_SIGNATURES`，均返回 7.4.7.32 且签名数组相同。查询已安装包得到 7.2.5.32，其签名数组与归档不同。

| 查询顺序 | 同一进程、同一线程在调用期间记录的清单行号 |
| --- | --- |
| 单次查询升级包 | 17、69、840 |
| 查询已安装包 | 无 |
| 连续查询升级包，第 1 次 | 17、69、840 |
| 连续查询升级包，第 2 次 | 17、69、840 |

`reader_update_completion_20261202_003225/app.log` 中同一线程的六条警告也是 17、69、840、17、69、840，第 69 和 840 行的记录均给出同一更新文件路径。现装更新组件的完成方法在签名比较返回 false 后写入 `wrong_apk=true`，随后再次以 `GET_SIGNATURES` 查询归档，结果含包名时写入 `apk_package`。两次查询能解释实机日志形态。实机的调用栈、比较返回值以及本次 `app_update` 事件中的 `errorMsg` 尚未取得，无法仅凭警告归因。

主缓冲区单独采集时，四对调用标记齐全，解析警告为零。加入系统缓冲区后，九条警告全部落在对应归档查询的标记之间。在云手机上另用修正后的设备观察脚本按进程过滤，仍收到九条警告。原始对照位于 `reader_parse_control_20261202_005450`，`combined.log` 的 SHA-256 为 `4673940c85c7381904b8a6ef84cbd308b7e1360899fb07930a83f9c56b2de616`。现装阅读器的主进程日志文件拒绝 shell 读取，系统报告该进程不允许 shell 分析；上述对照仅调用 Android 包管理器。[查询对照程序](../platforms/bytedance/tomato/python/android/ObserveArchiveParserCalls.java) · [设备观察脚本](../platforms/bytedance/tomato/python/android/observe_update_path.sh)

离线校验器按独立测试进程的查询标记和线程逐次核对对照。在阅读器日志中，第 17、69、840 行警告必须来自同一进程和线程，后两条的更新包路径还须完全一致。对 12 月 1 日 19:16 与 12 月 2 日 00:19、00:24、00:29、00:32 开始的五次更新分别复算，有失败通知的三份日志在该通知前依次记录到 1、1、2 组完整警告，另外两份缺少失败通知。组数表示日志中可观察到的次数。损坏标记、错线程、错路径等七个反例及计数检查通过。[离线校验器](../platforms/bytedance/tomato/python/verify_reader_archive_parser_calls.py)

### 2026-12-02 云手机先观察到更新文件缺失，随后记录失败通知

`Sample verified`。在同一云手机使用修正后的设备观察脚本，再次从阅读器的“关于番茄”页执行更新。本次主进程的两路日志均在失败通知前记录到同一线程的两组完整解析警告。设备观察器在末次存在性检查前取时 `1796145046.107351`，首次确认路径缺失后取时 `1796145046.109888`。同一设备上，阅读器第一次尝试取消通知的日志时间为 `1796145046.111063`，尝试发送“下载更新失败”的日志时间为 `1796145046.111971`。计入微秒截断，发送日志晚于路径消失 2.082 至 4.621 毫秒。

目录监听捕获到了前后对照文件的删除以及最终更新文件的移入，未捕获更新文件本身的删除事件。此次尚不能判定路径消失的具体操作、执行者和更新组件的失败原因。前后安装会话快照逐字节一致。系统日志缺少采集结束标记，完整窗口校验未通过。阅读页已恢复。

原始记录为 `reader_update_completion_20261202_010822`。其 `path_observer/observations.txt` 和 `path_observer/app.log` 的 SHA-256 分别为 `46fffe2661b9a3d6b52dbdd001be859dae6a3c814f3ef43f7d29f2af61da908f`、`e1a4a799360bb300f5c605003af6b2cf3fed059a56f6eb56eaeb32737cf406c9`。复算命令为 `python verify_reader_archive_parser_calls.py <对照目录> <采集目录>/app.log <采集目录>/path_observer/app.log --path-observer <采集目录>/path_observer`。[离线校验器](../platforms/bytedance/tomato/python/verify_reader_archive_parser_calls.py)

### 2026-12-02 应用内更新文件消失后的链接数与完整内容

`Sample verified`。在同一台 Android 13 云手机上，观察器以只读方式打开更新目录下的 `update.apk.part`，保持文件描述符直到路径消失。打开后和路径消失后的两次 `stat` 均作用于这个描述符，设备号和 inode 一致，大小均为 153,523,611 字节。链接数由 1 变为 0，内核将描述符的目标显示为原路径加 ` (deleted)`。随后从该描述符读到的完整 SHA-256 为 `c2d331411e770c8b0973e9426b86990ec3426440b311478c2fefcf6a45896236`，与此前保留的 7.4.7.32 升级包一致。说明这个文件的最后一个目录链接已被移除。

在同一共享存储卷的独立临时目录，对一个三字节文件保持描述符打开。改名后描述符指向新路径，链接数仍为 1；删除后指向带 ` (deleted)` 的新路径，链接数降为 0，仍可读得三个字节的原始摘要。两项实验均在各自持有描述符的期间比较 inode。

本次失败通知日志晚于原路径消失 1.899 至 4.082 毫秒。链接数为 0 的采样在通知日志之后，记录未给出最后一个链接被移除的精确时刻或执行者。完整窗口校验通过，安装器活动记录为零，前后安装会话一致。应用的失败触发条件仍未确认。

采集目录为 `reader_update_completion_20261202_012340`，其中 `path_observer/descriptor.txt` 与 `fd_control.txt` 的 SHA-256 分别为 `0b3ccc570ece23b9d01f18bf306307604bb2b48a5d7d8ed0c6970dceaf797615`、`67b4996ca77d96933aee6ef023716a13fa1c4b857c5253e587cdb929e3835901`。设备观察脚本以第三参数 `--hold-file` 启用本次观测，离线命令 `verify_reader_update_completion.py <采集目录>` 可复算 `held_candidate`。[观察脚本](../platforms/bytedance/tomato/python/android/observe_update_path.sh) · [离线校验器](../platforms/bytedance/tomato/python/verify_reader_update_completion.py)

### 2026-12-02 两种 Android 上下文查询现装包与升级包的签名

`Sample verified`。在同一台 Android 13 云手机的独立 shell 进程内，用系统上下文（包名 `android`）和同进程的阅读器包上下文（包名 `com.dragon.read`）分别查询显式指定的 `com.dragon.read`。对照输入为现装 7.2.5.32 的安装文件和应用内下载的 7.4.7.32。两者整包摘要与此前留样一致。两种上下文对同一样本返回的旧接口证书、当前签名者、归档轮换历史和下表结果逐字段相同。

| 交给 Android 查询的证书 | SHA-256 前缀 | 现装包是否识别该证书（X.509 原始字节 / SHA-256） |
| --- | --- | --- |
| 现装包当前证书 | `dad61dc4` | true / true |
| 升级包当前证书 | `1a5a8913` | false / false |
| 升级包轮换历史中的旧证书 | `c6bbd352` | false / false |

旧接口 `GET_SIGNATURES` 对升级包返回 `c6bbd352`，现代接口对该包返回当前证书 `1a5a8913`，以及按旧、新排序的两张历史证书。仅切换本实验的查询上下文，未能解释此前阅读器比较函数在独立进程中返回 true 的原因。此次实验全程调用系统包管理器，没有运行阅读器的比较函数，也未取得其在实际更新时的入参、返回值或失败原因。

新增命令 `--signing-contexts <设备上的归档路径>`，要求 Android API 28 或更高版本，且归档对应的应用已安装。样本运行记录位于 `reader_signing_contexts_20261202_014136`，`installed.json` 和 `update.json` 的 SHA-256 分别为 `b4813f16926278a1315be0a81ba99566b81b4323b1da6e180970892e81100e20`、`f772615c157934b8afec483b50d85840a4173a5a7d17fcaaa5488e3009e5745f`。现有 `--package` 和 `--archive` 均已实机复测。10 月 31 日历史证据与采集源码绑定，在原始提交 `b46c56c` 上通过了离线校验和三个反例检查。[设备采集命令](../platforms/bytedance/tomato/python/capture_vm9_package_identity_android_20261031.py)

历史校验器现从归档快照读取 10 月 31 日的 Java 采集源码和 Python 驱动，两份文件均与当时发布的摘要逐字节匹配。当前工作树已用未改动的历史证据重新通过同一套校验。

### 2026-12-02 升级包签名轮换中的 installed-data 能力

`Sample verified`。用 Android Build Tools 35.0.0 的 apksig 验证官方旧版归档 7.2.5.32、应用内下载的 7.4.7.32 和云手机现装 7.2.5.32 留样。分别固定 API 27、28、33，九项验签结果均与此前记录一致。本次另用 ADB 读取设备当前安装文件的 SHA-256，与现装留样 `2aebb1e9…` 一致。

在 API 28 和 33 上，官方旧版和升级包的有效签名者均为 `1a5a8913…`。两份 APK 的已验证轮换链均将 `c6bbd352…` 列为祖先证书，四次读取的 `SignerCapabilities.hasInstalledData()` 均为 true。该标志属于这张祖先证书。云手机现装包使用的 `dad61dc4…` 不在升级包的轮换链内，无法依据这条链满足 Android 保留安装数据的签名条件。此结果与此前系统安装器的 -7 一致。旧独立试验只保存了应用比较函数的布尔结果；本次未采集函数入参或运行时返回值，应用内失败原因仍未确认。

使用 `java --class-path <apksigner.jar> ReadApkSignerHistory.java --installed-data <APK路径...>` 可复算。采集目录为 `reader_update_lineage_20261202_020944`，`lineage.txt` 的 SHA-256 为 `1777478014b29d955aec6bd36259a3df46d5f582792d243c79119c2a49c98aa7`。省略选项时输出保持原有九行。[只读验签程序](../platforms/bytedance/tomato/python/android/ReadApkSignerHistory.java)

### 2026-12-02 允许系统通知后再次执行应用内更新

`Sample verified`。云手机主用户原先关闭了阅读器的 `POST_NOTIFICATIONS` 权限，AppOps 为 `ignore`。临时授予该权限后，在“关于番茄”页执行一次正常更新。Android 通知服务在采集开始后 33 毫秒创建下载进度通知（2131832596），33.661 秒创建失败通知（2131832594）。两条活动记录的发布应用均为 `com.dragon.read`，渠道均为 `update_channel_01`。进度通知标题含版本 7.4.7.32；失败通知的标题为“番茄免费小说”，正文为“下载更新失败”。

完整观察窗口为 50.675 秒。目录轮询读到 153,523,611 字节的最终文件；解析日志指向该文件。窗口内安装器活动记录为零，前后安装会话一致。允许投递通知后，阅读器仍报告更新失败。通知中没有更具体的失败原因。实验后权限的授权位、标志及 AppOps 均恢复原值。撤销权限后这条已投递的通知仍在，已通过系统通知栏将其单独清除，并回到原章节的阅读页。

原始更新采集为 `reader_update_completion_20261202_021705`，权限对照为 `reader_notification_control_20261202_021702`。对照中的 `notice_2131832594.txt` SHA-256 为 `a515ada9b657bb96b0bb73035e8259710b0515d80fdc2afec272c75c6ee8adf29`。使用 `verify_reader_update_completion.py <更新采集目录> --notification-control <权限对照目录>` 可核对投递应用、时间窗、失败正文和权限状态。另以采集目录错配、过期通知、发布应用不符及权限未恢复四个反例验证拒绝路径。[离线校验器](../platforms/bytedance/tomato/python/verify_reader_update_completion.py)

### 2026-12-02 更新组件两条日志路径的云手机对照

`Sample verified`。核对云手机现装版本的更新组件，通知禁用时的警告直接调用 `android.util.Log.w`；签名检查失败分支中的 `sign check error` 则调用 `com.bytedance.common.utility.Logger.e(String,String)`，后者先检查写入器是否接受级别 6。两处都使用 `UpdateHelper` 标签。8 份正常更新采集的应用日志均未匹配到 `sign check error`，其中 7 份捕获到通知禁用警告。

在同一台云手机的独立 shell 进程加载现装 APK 中的 Logger，整包 SHA-256 与现装留样 `2aebb1e9…` 一致。以同一标签、同一线程分别直接调用 Android 和阅读器日志接口。初始级别为 4，两条路径的 warning、error 均可见；在测试进程将级别设为 7 后，仅直接调用的 warning、error 可见；恢复级别 4 后四条消息再次全部可见。三个阶段的结束标记均在同一线程，完整顺序共 13 条。

现装 APK 的 DEX 中有两个直接调用 `Logger.setLogLevel` 的位置，传入值均为 2。另有一处 `uj2.w.u` 注册 `uj2.k` 写入器，其双参数错误方法转交给 `LogWrapper.error`，后者还有自己的级别判断。级别 7 是独立进程的实验设置。正式更新的日志没有给出当时的级别或写入器，已有的通知警告不足以证明签名诊断在那个时刻可见。签名比较结果和应用内失败原因仍未确认。

本地对照记录位于 `reader_update_log_routes_20261202_023113`。`sample.log` 的 SHA-256 为 `319a759e99f564d92478de940fe83dfe50187001d82f0fcaf79a5477cf1212e6`。复测时以现装 APK 和对照程序的 DEX 组成类路径，在独立 `app_process` 中运行 `ObserveUpdateLogRoutes`，采集 main 缓冲区的 `UpdateLogControl` 标签，并以程序输出的 PID 过滤。[设备对照程序](../platforms/bytedance/tomato/python/android/ObserveUpdateLogRoutes.java)

### 2026-12-02 更新文件最后一个链接移除后的 Android 归档证书查询

`Sample verified`。在同一 Android 13 云手机先用应用内升级包的临时副本做对照，设备端 SHA-256 与此前保存的 `c2d33141…` 相同。观察程序打开该文件，以 Android 的 `getPackageArchiveInfo(..., GET_SIGNATURES)` 分别查询原路径和自身打开的文件描述符路径。移除目录项前，两次均读到 `com.dragon.read`、7.4.7.32 和同一张旧接口证书 `c6bbd352…`。移除后，原路径查询返回空；同一描述符仍能读到相同的包名、版本和证书。

再在阅读器内执行一次正常更新。独立 shell 进程在最终文件出现时以只读方式打开它，路径消失后进行两次查询。描述符对应的设备号和 inode 一致，链接数从 1 变为 0，大小为 153,523,611 字节。原路径返回空，描述符查询仍与对照一致。本次完整窗口中，最后一条主进程解析日志后 505 毫秒，更新组件尝试发送失败通知；未观察到安装器活动，前后安装会话一致，原章节已恢复。此次未取得阅读器自身证书比较函数的入参或布尔结果，不能据此把应用内失败归因于路径消失。

更新窗口位于 `reader_update_completion_20261202_024532`。配套独立查询记录位于 `reader_after_removal_20261202_024322`，`control.txt` 和 `watch.txt` 的 SHA-256 分别为 `1fd1094d5a246f668e72cd919bb0ae621914bcfa07a48b255429ab900f9174e2`、`a247e7f39cbcf3ec006a5528930b651686883df309f2b6c6d11c2a0dd2fc737d`。编译设备观察程序后，以 `app_process` 运行 `ObserveArchiveAfterRemoval control <临时副本的绝对路径>`，在输出 `opened` 后移除副本；以 `watch` 模式运行时，在路径尚不存在时启动，待 `ready` 后从阅读器启动更新。[设备观察程序](../platforms/bytedance/tomato/python/android/ObserveArchiveAfterRemoval.java)

### 2026-12-02 第二组 APK 解析警告前后的路径采样

`Sample verified`。在云手机上再次从阅读器启动更新。观察器在最终路径 `update.apk.part` 可见期间记录成功 `stat` 调用的起止时间、设备号、inode、链接数和字节数。两路应用日志均在本次失败通知前捕获到两组完整的清单解析警告，组内行号依次为 17、69、840，两组均来自同一线程。26 次路径采样全部读到同一设备号和 inode，链接数均为 1，大小均为 153,523,611 字节。

以设备微秒时钟对齐，第二组第一条警告之前的 19.693 毫秒内有一次成功采样；该组最后一条警告之后的 30.840 毫秒内又有一次成功采样。最后一次成功采样至少晚于该组最后一条警告 525.145 毫秒。计算只使用整个调用区间落在警告一侧的采样，并计入微秒截断。第一组之前缺少成功采样。两组警告是解析器的运行记录，均未提供解析 API 的返回值。离散采样也不能确定采样间每个瞬间的路径状态。

此次消失区间与失败通知日志重叠，两者先后仍无法由本轮确定。系统日志缺少更新开始和结束标记，未通过完整窗口校验。安装会话的前后快照逐字节相同，原章节已恢复。原始采集为 `reader_update_completion_20261202_025235`，`path_observer/pathname_stats.txt` 的 SHA-256 为 `21ac962806dc61026842772f26d4f17c7d8cbd15b8e17f8541794d9fb6751978`。

设备观察脚本支持第三参数 `--sample-identity`。按前述命令向校验器传入 `--path-observer` 即可复算逐组的路径采样。四项边界回归覆盖时间截断与采样重叠、inode 替换和跨线程日志，11 份现有应用日志的警告组计数与修改前一致。[设备观察脚本](../platforms/bytedance/tomato/python/android/observe_update_path.sh) · [离线校验器](../platforms/bytedance/tomato/python/verify_reader_archive_parser_calls.py)

### 2026-12-02 云手机更新窗口的三处日志标记

`Sample verified`。在空载对照中，使用 `logcat -f` 的进程仍在运行，文件后来增长到 4096 字节。核对命令行和输出路径后已停止该进程。正式更新的缺标另有记录。03:05 的采集留有三个设备回执，连续日志只记录了设置页对照标记。03:21 的逐阶段读回缺少开始和结束标记，03:25 的读回缺少设置页对照标记。两份逐阶段读回都未通过校验。

03:32 再次从原客户端启动更新。设备端脚本在每次写入前后读取微秒时钟，立即从 main 缓冲区读取带本次编号的日志。宿主机另行连续记录系统活动。开始和设置页对照第一次均读回成功；结束标记第一次读回为空，第二个独立编号在两路日志中时间一致。三处有效标记均落在对应回执区间内。采集目录为 `reader_update_completion_20261202_033232`，复算命令为 `python verify_reader_update_completion.py <采集目录>`，`system.log` 的 SHA-256 为 `11bdcbb3fe423de7cf1fd8151a3f2931a5530836cfeddbb4d32c3758d6458bde`。[设备标记脚本](../platforms/bytedance/tomato/python/android/record_update_window.sh) · [离线校验器](../platforms/bytedance/tomato/python/verify_reader_update_completion.py)

本次窗口长 50.153 至 50.155 秒，目录采样最大间隔 1.058 秒。最后一次看到升级包时大小为 153,523,611 字节，最后一条解析日志早于文件消失。应用随后尝试发送失败通知，与最后一条解析日志相隔 525 毫秒。目录采样无法区分通知与文件消失的先后。窗口内系统日志中的安装器活动为零，前后安装会话编号相同，设置页对照活动可见，原章节已恢复。

### 2026-12-02 完整更新窗口中的路径消失与失败通知顺序

`Sample verified`。在云手机上的同一次应用内更新中，路径观察器在点击升级前就绪，在设置页对照结束后停止。开始、结束和设置页对照三个标记均在设备主缓冲区和连续日志中出现。窗口长 62.806 至 62.808 秒。宿主机日志和路径观察器日志记录到同一进程、同一毫秒内唯一一次尝试发送更新失败通知。设备在最后一次确认文件存在之前取时 `1796154389.234697`，在首次确认路径缺失之后取时 `1796154389.237017`，失败通知日志时间为 `1796154389.238192`。计入微秒截断，通知日志晚于路径消失 1.174 至 3.496 毫秒。三个标记齐全的这次观察与 01:08 那次独立样本的事件顺序一致。

目录事件记录到了升级包移入最终路径和前后对照文件的删除，缺少升级包的删除事件。执行移除的进程和引发更新失败的条件仍待确定。前后安装会话编号一致，原章节已恢复。私有采集目录为 `reader_update_completion_20261202_034413`，其中 `path_observer/observations.txt` 和 `path_observer/app.log` 的 SHA-256 分别为 `7a8ec4a2640d157a38703b8b4ccd852708884c9acf89614c20a83e9c6a8605d3` 和 `2a2b602e89e0606bc37ae4e7344dc6b2d10cef81d9cc9d79cc9181b61ba729b4`。运行 `python verify_reader_update_completion.py <采集目录>` 可复算通知日志相对路径消失的时间上下界。[离线校验器](../platforms/bytedance/tomato/python/verify_reader_update_completion.py)

### 2026-12-02 升级包失去最后一个链接时的文件名

`Sample verified`。现装版本的普通更新完成逻辑使用 `update.apk.part` 和 `update.apk`，转为正式文件的方法调用 `File.renameTo`。失败详情有单独的事件字段，包括 `app_update/download` 的 `errorMsg` 和 `test_package_download_state` 的 `fail_reason_download`。普通 ADB 对应用外部日志文件的读取返回权限拒绝，未取得正式运行中这些字段的值。

在同一台云手机的共享存储中，以三字节测试文件做两组对照。两组均保持只读描述符打开，并通过内核 fdinfo 确认监听已登记。直接删除后，描述符显示 `update.apk.part (deleted)`，监听收到属性变化、删除和监听终止。先改名再删除后，描述符显示 `update.apk (deleted)`，监听额外收到移动事件。对照原始输出位于 `reader_update_completion_20261202_035323/inode_controls.txt`。该轮正式采集保留了临时文件名和零链接数，但缺少失败通知，未通过整段校验。

03:57 再次执行普通更新。内核登记的监听号对应的设备号和 inode 与只读描述符一致，掩码包含文件自身移动和删除。路径消失后链接数从 1 变为 0，描述符显示 `update.apk.part (deleted)`。仍可读取 153,523,611 字节，SHA-256 与既有升级包一致。整个窗口内文件监听未收到事件；描述符只能确定最终的文件名及链接状态，无法还原所有中间操作或识别执行者。本次失败通知日志减去路径消失时刻的区间为 −3.337 至 +5.158 毫秒，单靠本次采集无法排序。三个窗口标记完整，原章节已恢复。

设备观察器新增第三参数 `--watch-inode`。对私有采集 `reader_update_completion_20261202_035705` 运行 `python verify_reader_update_completion.py <采集目录>` 可复算。`path_observer/descriptor.txt` 的 SHA-256 为 `02bb4e87921140261f529fd0b7ffdfa32deb71f2c4099ef85e1e165d776eeb41`。[观察器](../platforms/bytedance/tomato/python/android/observe_update_path.sh) · [校验器](../platforms/bytedance/tomato/python/verify_reader_update_completion.py)

### 2026-12-02 在应用内更新期间从原路径查询升级包证书

`Sample verified`。在 Android 13 云手机执行一次正常更新，独立 shell 进程在最终临时文件出现后，按其原路径调用 Android 的包归档查询接口。两次查询均取得包名 `com.dragon.read`、版本 7.4.7.32 和与既有样本一致的旧接口证书。宿主机和设备端的阅读器日志各记录到一组完整的清单解析警告，随后均记录到尝试发送失败通知。

第一次查询结果比通知日志早 647.724 至 648.725 毫秒。第二次在阅读器那组解析警告结束后、路径消失前开始，结果记录比通知日志晚 56.275 至 57.276 毫秒。每次查询前后均读取设备壁钟，结束时间包含证书摘要的计算。确认路径消失后，按该路径重新查询返回空值；仍打开的描述符指向同一 inode，链接数为零，经此描述符仍能取得相同版本和证书。本次测量覆盖独立进程的 Android 查询，阅读器进程内比较函数的返回值仍未知。

本次失败通知日志晚于路径消失 7.429 至 9.775 毫秒。更新窗口的三个标记均核对通过，前后安装会话编号相同，原章节已恢复。原始运行目录为 `reader_update_completion_20261202_040738`。用 `ObserveArchiveAfterRemoval sample <升级包绝对路径>` 启动观察器后执行更新，将其输出传给现有校验器的 `--timed-queries`，并用 `--path-observer` 指定同次采集的路径观察目录。此次 `reader_archive_timed_20261202_040649/observer.txt` 的 SHA-256 为 `0ca96ccae21bb663521ff838f81dc387306003788a6b23a001433903e56469e0`。[设备观察器](../platforms/bytedance/tomato/python/android/ObserveArchiveAfterRemoval.java) · [离线校验器](../platforms/bytedance/tomato/python/verify_reader_archive_parser_calls.py)

### 2026-12-02 超时日志前后的临时下载文件与完整升级包

`Sample verified`。再次从云手机阅读器发起正常更新，设备观察器在 `update.apk.part.tp` 只有 15,484 字节时以只读方式打开它，持续持有同一描述符。在打开文件和采到 `update.apk.part` 之间，记录了五条与 7.4.7.32 升级包 GET 请求对应的超时日志；不同组件可以记录同一次超时。最终路径和打开的描述符指向同一设备号和 inode，均为 153,523,611 字节。路径消失后链接数为零，描述符显示 `update.apk.part (deleted)`，从该描述符读取的 SHA-256 与既有完整升级包相同。本次更新在多条超时日志后取得了完整文件。

失败通知日志晚于路径消失 1.566 至 7.354 毫秒。窗口内未观察到系统安装器活动，前后会话编号相同，三个标记齐全，原章节已恢复。客户端完成处理报告失败的具体条件仍未知。设备观察器新增参数 `--track-transfer`，在文件消失后才计算摘要。原始采集为 `reader_update_completion_20261202_041609`，`path_observer/transfer.txt` 的 SHA-256 为 `f7a21d419df9ffbd79e40b169108ca43368cb8e4a3fd1582750a5a763202178a`。用 `python verify_reader_update_completion.py <采集目录>` 可复算。[设备观察器](../platforms/bytedance/tomato/python/android/observe_update_path.sh) · [离线校验器](../platforms/bytedance/tomato/python/verify_reader_update_completion.py)

### 2026-12-02 失败通知前后对正式升级包路径的检查

`Sample verified`。从云手机现装 APK 直接读取的 `classes15.dex` 与本地分析样本 SHA-256 一致（`281913a7…`）。手动更新的完成方法在改名返回 false 时保留进入改名步骤时的成功标记，随后对目标文件计算摘要，并再次检查目标是否为普通文件。目标检查为 false 时清除成功标记，之后按取消状态区分不同消息。因此仅从改名返回值不能推出发出了失败通知。这描述的是到达上述步骤且调用正常返回的分支。

在同一设备另设临时目录，以现装 APK 的 `DigestUtils.md5Hex(File)` 和 Java 的 `File.isFile()` 做对照。改名成功时，目标为三字节样本，摘要正确且目标为普通文件。改名因目标为目录而失败时，源文件仍在，目标查询依次返回 null 和 false。单独删除源文件且目标路径缺失时，目标查询同样返回 null 和 false。运行 `ObserveUpdateFileEvents <临时目录的父目录> --destination-digest`，将观察程序 DEX 和现装 APK 加到类路径即可复测。[设备对照程序](../platforms/bytedance/tomato/python/android/ObserveUpdateFileEvents.java)

04:34 正常更新期间，在临时包出现及消失后的一段时间内，对源和目标分别进行普通文件检查。97 组检查中，源 `update.apk.part` 有 33 次为普通文件，目标 `update.apk` 有 0 次为普通文件。通知前 7.994 毫秒内和通知后 16.496 毫秒内各取得一次目标检查为 false 的样本。相邻两次目标检查的最大间隔保守上界为 69.561 毫秒，不能排除采样间短暂出现过正式文件。三个更新窗口标记齐全，安装器活动记录为零，前后会话编号一致，原章节已恢复。尚未记录这次客户端的改名调用或目标检查返回值。

记录位于 `reader_update_completion_20261202_043401`。`path_observer/destination.txt` 的 SHA-256 为 `17b3d6c8f7f47f02714b5afb43e907da3728a19e0e2a7e5880c50cadc1627cbf`。设备脚本选项为 `--sample-destination`，运行 `python verify_reader_update_completion.py <采集目录>` 可复算。[设备观察器](../platforms/bytedance/tomato/python/android/observe_update_path.sh) · [离线校验器](../platforms/bytedance/tomato/python/verify_reader_update_completion.py)

### 2026-12-02 在云手机通知栏点开更新失败通知

`Sample verified`。在用户 0 临时启用阅读器的通知权限后，从应用内发起更新，系统先后发布进度通知和“下载更新失败”。失败通知与同次系统活动管理记录指向同一个 `startActivity` 类型的 PendingIntent，记录中的 `requestIntent` 为空。现装版本的失败通知构造方法使用无参数的 `new Intent()` 设置点击动作，并开启点击后自动移除。

回到原阅读页后，从系统通知栏点选“下载更新失败”。系统事件 `notification_clicked` 的键与本次失败通知完全一致，时间比通知创建晚 63.815 秒。点击后，同一 PendingIntent 的系统记录显示 `sent=true canceled=false`，失败通知从活动列表中消失。前台仍是同一个 ReaderActivity，原章节的版本提示仍可见。此次点击没有显示进一步的错误详情。测试后已核对通知权限、权限标志和 AppOps 恢复到试验前状态。

同一台设备对现装主进程执行 Android 方法采样时，`am profile start --sampling 10000` 以状态 255 结束，系统报告该进程不可调试且不允许 shell 性能分析，输出文件为零字节。本轮未取得客户端改名或失败处理的调用记录。

私有更新及通知采集分别位于 `reader_update_completion_20261202_045814` 和 `reader_notification_control_20261202_045810`，`notification_click.log` 的 SHA-256 为 `0952ea1725c0fbe016fc4ec7301de325c5b979df3bddbb1084a433b56f0f525e`。运行 `python verify_reader_update_completion.py <更新目录> --notification-control <通知目录>` 可复算。[离线校验器](../platforms/bytedance/tomato/python/verify_reader_update_completion.py)

### 2026-12-02 独立进程中客户端与 Android 读取的证书输入

`Sample verified`。此前的独立测试应用保存了比较函数的布尔结果，没有保存它实际取得的两组证书。这次在云手机上用两个新建的 shell 进程分别采集输入。两个进程均为 UID 2000，使用包名为 `com.dragon.read` 的包上下文和现装 APK 中的读取方法。该版本读取方法所在的 `classes23.dex` 与本地归档逐字节摘要一致，SHA-256 为 `09c8cd146d8bb1bcf6a45583ea4820f67d869915c307b0a57209d11b2f4f47c4`。

| 查询对象 | Android 旧接口证书 SHA-256 前缀 | 客户端读取结果 |
| --- | --- | --- |
| 现装 7.2.5.32 的包记录 | `dad61dc4` | `null` |
| 同一现装 APK 按归档路径读取 | `dad61dc4` | `dad61dc4` |
| 官方升级包 7.4.7.32 按归档路径读取 | `c6bbd352` | `c6bbd352` |

两份完整 APK 的 SHA-256 已核对。两个新进程的输出逐字节相同，Android 三项结果与 01:41 的包上下文查询一致。这说明在本次 shell 进程中，客户端没有取得现装包证书，而直接调用 Android 包管理器能够取得它。此前测试应用和实际更新进程的输入仍未知，旧报告的 `true` 不能作为“两张证书相等”的证据。本次没有调用比较函数，也未判定应用内更新失败的原因。

私有记录为 `reader_certificate_inputs_20261202_053029/inputs.json` 和 `repeat.json`，SHA-256 均为 `bbd38835adbc8960bdf55b93a26cf9d24636a72a50ddca5aec51e32b11584b92`。复测时将观察程序 DEX 与现装 APK 加入类路径，以 `app_process /system/bin ObserveUpdateCertificateInputs <升级包路径>` 启动新进程。[设备观察程序](../platforms/bytedance/tomato/python/android/ObserveUpdateCertificateInputs.java)

### 2026-12-02 独立进程读取现装证书时报告应用未初始化

`Sample verified`。在云手机上启动五个独立 shell 进程，以同一包上下文分别读取现装包证书。每次 Android 包管理器均返回现装 7.2.5.32 的证书（SHA-256 前缀 `dad61dc4`），每次客户端读取方法均返回 `null`。两次采集在该调用的起止标记之间记录到同一进程、同一线程的 `SignUtils` 警告，异常为 `java.lang.IllegalStateException: App has not been initialized !`。两次采集的实时日志和缓冲区读回均逐行吻合。其余三次缺少至少一个标记。

这一异常解释了独立进程中的空值。检查已有的 22 份非空应用内更新日志，未找到同一条警告，阅读器实际更新失败的原因仍待确定。设备观察程序增加 `--installed-only` 参数。原始记录为 `reader_installed_query_20261202_055126`，完整窗口的 `one.live` 和 `five.live` 的 SHA-256 分别为 `ee4194e8b91105a4dfe80020c86dd315d38320f7a41413eb3654f5b2748e4fd6` 和 `02f60bfa41495fc71d50120d5a285d5fdd9acdf877ab99af0304f193047e4c10`。[设备观察程序](../platforms/bytedance/tomato/python/android/ObserveUpdateCertificateInputs.java)

### 2026-12-02 云手机更新进度、临时包解析与失败通知的时间顺序

`Sample verified`。以同一次更新的设备开始标记为零点，28 份系统通知快照记录了 23 个不同的更新时间。首个观测值为 0%，最后一次观测到的进度更新在第 33.930 秒，显示 94%，也是本轮最高观测值。第 34.897 秒，`PackageParser` 针对 `update.apk.part` 记录了清单第 840 行的 `No actions in intent filter` 警告。第 36.010 秒，系统创建了“下载更新失败”通知，距最后一次观测到的进度更新 2.080 秒，距解析警告 1.113 秒。这段应用日志没有给出更新任务的失败码。进度通知按快照采样，两个样本之间可能出现过更高值。

目录采样中 `update.apk.part` 达到 153,523,611 字节。三个设备窗口标记齐全，窗口内没有观察到安装器活动，前后安装会话编号一致。下载期间查询下载服务和下载通知服务，两者均返回 `nothing to dump`。前一轮曾采到 96%，返回阅读页时导航中断，该轮单独保留。此次完整更新窗口结束后，通知权限已撤销，但最后一次 ADB 查询失败，通知权限汇总未保存。本次只复算更新窗口和通知序列，现有记录仍无法确定客户端报告失败的条件。

原始目录为 `reader_update_completion_20261202_061406` 和 `reader_notification_control_20261202_061402`。运行 `python verify_reader_update_completion.py <更新目录> --notification-progress <通知目录>` 可复算。原有 `--notification-control` 入口对上一组完整权限记录复算出 63.815 秒的失败通知点击间隔。[离线校验器](../platforms/bytedance/tomato/python/verify_reader_update_completion.py)

### 2026-12-02 升级包清单第 840 行警告与归档查询返回值

`Sample verified`。用 Android Build Tools 35.0.0 的 `aapt2 dump xmltree --file AndroidManifest.xml` 读取完整升级包留样（SHA-256 前缀 `c2d33141`）。清单第 840 行是 `GameCenterSplashActivity` 的 intent-filter，唯一子项是第 841 行的 `android.intent.category.LAUNCHER`，没有 action。06:14 更新窗口的应用日志中，与临时升级包路径匹配的只有第 840 行一条警告；另外两条包解析器警告指向不同的插件归档。这份日志不足以统计阅读器实际调用了几次归档查询。

在同一台 Android 13 云手机，先后将两个只含该二进制清单的测试归档放到同一临时路径。其中一份未签名，另一份使用临时测试证书做 v2 签名。两份清单与完整升级包内的条目逐字节相同，清单 SHA-256 为 `3409926bfbe3117cdf1cb3fcc3589d5add63082c97b92c8938f006c3bab159f0`。分别用标志 0 和 `GET_SIGNATURES` 调用 Android 的 `getPackageArchiveInfo`，每次调用都在同进程、同线程的开始和结束标记之间记录到第 840 行警告。

| 归档 | 查询包信息（标志 0） | 查询包信息及签名 |
| --- | --- | --- |
| 仅含清单，未签名 | com.dragon.read，7.4.7.32 | 返回 null |
| 同一清单，v2 测试签名 | com.dragon.read，7.4.7.32 | 返回同一包名和版本，1 张证书 |

这条警告可以与成功的包信息及证书查询同时出现。四次调用均未执行安装，测试签名只用于对照。阅读器在实际更新期间选择的查询标志、取得的返回值和作出失败判定的条件仍未知。

编译设备对照程序后，以 `app_process /system/bin ObserveArchiveParserCalls --query-flags <归档绝对路径>` 复测，将程序 DEX 置于 CLASSPATH 并采集 main 和 system 日志。原始采集为 `reader_archive_flags_20261202_071649`，两份完整日志 `unsigned-1.log`、`signed-1.log` 的 SHA-256 前缀分别为 `d286d3bf`、`8b018258`。原有单参数模式已在云手机现装 APK 上复测。[设备查询程序](../platforms/bytedance/tomato/python/android/ObserveArchiveParserCalls.java)

### 2026-12-02 手动更新完成时 MD5 的用途与文件可读性

`Sample verified`。直接读取云手机现装 APK 的 `classes15.dex`，SHA-256 与分析样本一致（`281913a7…`）。在手动更新完成方法 `a0.S` 中，到达改名后的摘要处理时，`DigestUtils.md5Hex(File)` 的结果只用来判断是否写入更新事件的 `md5` 字段。写入方法调用 `JSONObject.put`。结果为空或非空，两条路径都汇合到对正式目标文件的 `isFile()` 检查；这段代码没有读取预期摘要或比较两个 MD5。后台更新包校验方法 `a0.G` 另有 `equalsIgnoreCase` 比较和 `checkBgDownloadApkValid: md5 not match` 日志。

在 `a0.S` 的普通更新路径，临时包已通过普通文件检查并进入签名比较后，方法内唯一直接对这个临时包调用 `delete()` 的位置在签名检查失败处理中。另有源文件检查失败时的较早删除调用。仅凭目录项消失或摘要为空，仍无法确认哪次调用实际发生，也无法将删除归属到阅读器进程。

在同一台 Android 13 云手机上以 shell UID 2000 加载现装 APK 的原版摘要函数。在 shell 私有临时目录对同一个三字节普通文件依次设置权限 0600、0000、0600。三次 `File.isFile()` 均为 true；两次可读阶段得到相同的正确 MD5，不可读阶段得到 null。在新进程重复三阶段实验，输出逐字节一致。此试验只改动测试文件的权限。此前在目标路径缺失或目标为目录时，得到的是 MD5 为 null 且 `isFile()` 为 false。

原始采集位于 `reader_digest_readability_20261202_160657`，`readability.txt` 和 `repeat.txt` 的 SHA-256 均为 `f99e1e21db78e2e28c2c8f5434ad4811b2f69120555a2a536294fb1445d5266e`。以观察程序 DEX 和现装 APK 组成 CLASSPATH，运行 `app_process /system/bin ObserveUpdateFileEvents <shell可设置权限的临时目录> --digest-readability` 可复测。原有普通模式和 `--destination-digest` 均已实机回归。[设备观察程序](../platforms/bytedance/tomato/python/android/ObserveUpdateFileEvents.java)

### 2026-12-02 具备应用上下文时原版比较函数对升级包返回 false

`Sample verified`。两个独立 shell 进程使用现装 APK 的读取方法查询现装证书，均得到 null，而同一进程直接向 Android 包管理器查询时均取得一张证书。在每个进程中，另以相同参数调用该读取方法使用的包记录查询函数，取得完整异常栈。两个进程均从 `App.context()` 抛出“App has not been initialized”，经过 `l15.a.b`、`l15.a.a` 到达包记录查询函数。设备端读取的 `classes23.dex` 的 SHA-256 与本地分析样本一致。

在同一台 Android 13 云手机上，临时安装一个无网络权限的独立测试应用。以该应用自己的 Android Application 初始化现装阅读器代码所用的应用上下文，再以阅读器包名向原版方法查询。初始化前，两次读取现装证书都得到 null；初始化后，两次均得到与 Android 相同的现装证书。读取版本 7.2.5.32 的现装文件和版本 7.4.7.32 的完整官方升级包前，已在设备上分别核对整包 SHA-256（前缀 `2aebb1e9`、`c2d33141`）。在两个不同进程、同一测试 UID 中分别取得下表结果。

| 用于比较的归档 | 现装包记录证书 | 客户端及 Android 读取的归档证书 | 原版比较函数 |
| --- | --- | --- | --- |
| 现装 7.2.5.32 | dad61dc4… | dad61dc4… | true |
| 官方升级包 7.4.7.32 | dad61dc4… | c6bbd352… | false |

证书列为旧接口 `GET_SIGNATURES` 返回的证书 SHA-256 前缀。两份归档的证书已逐项与早先的独立 Android 结果核对。这次复现了签名不匹配返回 false 的条件。阅读器真实更新进程的比较返回值及删除调用仍缺少同一次运行的记录。完成后已核对测试包卸载和升级包测试副本清除。

私有采集位于 `reader_package_query_20261202_162807`。其中 `one.json`、`app/first.txt`、`app/second.txt` 的 SHA-256 前缀分别为 `9df96c6a`、`6fe2958f`、`94d3195d`。独立 shell 查询可使用 `ObserveUpdateCertificateInputs --installed-stack`。测试应用在自己的外部文件目录读取 `candidate.apk`，运行入口为 `am instrument --user 0 -w local.reader.certprobe/.ContextQuery`。[独立查询程序](../platforms/bytedance/tomato/python/android/ObserveUpdateCertificateInputs.java) · [测试应用](../platforms/bytedance/tomato/python/android/update_certificate_context/ContextQuery.java)

### 2026-12-02 阅读器日志写入器对签名错误可见性的影响

`Sample verified`。在 Android 13 云手机上，以两个独立 shell 进程加载现装 APK（整包 SHA-256 前缀 `2aebb1e9`）。每次都先用 Android 的 `Log.e` 和更新组件使用的双参数 `Logger.e` 发送带测试标签的消息，两条错误均在 logcat 可见。随后注册现装代码中的 `uj2.k` 写入器，日志级别在注册前后均为 4。再次发送时，同线程的 Android 直接错误和阶段结束标记都可见，实时采集没有记录测试标签的 `Logger.e` 消息。

对同一测试进程的 `LogWrapper` 默认缓存按标签、消息正文和级别核对。发送前没有两条目标记录，发送后各出现一次，警告为级别 5，错误为级别 6。两次新进程结果一致。通过这条写入路径，系统日志缺少错误行时，应用仍可能已经记录了错误。此处观察到的是测试消息。真实更新进程当时选用的写入器、应用日志及最终失败原因仍未取得。

从书城进入“我的”→设置→“反馈与帮助”，实际显示“客服中心”。首页截图可见功能许愿、广告反馈、服务记录、常见问题和在线咨询，未展示此次更新的失败详情。随后返回并确认书城标签恢复为选中。本轮没有再次下载升级包。

私有采集位于 `reader_update_help_20261202_164641`。两份缓存记录 `cache1.stdout`、`cache2.stdout` 的 SHA-256 前缀为 `de1d2ee19d44`、`e1735afd6676`，配对实时日志前缀为 `daa44edeb88a`、`8515ad739981`。复测时先以 logcat 采集 main 缓冲区的 `UpdateLogControl` 标签，将观察程序 DEX 与现装 APK 加入 CLASSPATH，再运行 `app_process /system/bin ObserveUpdateLogRoutes --reader-handler`。两次各核对八条同线程记录；原有无参数模式核对十三条。[设备观察程序](../platforms/bytedance/tomato/python/android/ObserveUpdateLogRoutes.java)

### 2026-12-02 手动更新的失败原因如何进入应用事件

`Sample verified`。核对云手机现装版本的 `classes15.dex`，SHA-256 与分析样本一致（`281913a7…`）。下载完成方法 `a0.S` 走到末尾时，只有完成状态为失败且原因字符串非空，才会依次调用 `y.g(reason)` 和 `y.f(..., "fail", reason)`。按此版本字节码，两个方法分别将原因放入 `test_package_download_state.fail_reason_download` 和 `test_invitation_download.error_msg`。它们都通过 `y.x` 把事件交给应用的 `ApplogService.onEvent`。交接点没有直接写入 Android 系统日志或用户可见文件；服务随后如何保存这些事件，本次未测。

在同一台 Android 13 云手机上启动两个独立 shell 进程。每次在该进程内注册本地事件接收器，回读确认是同一对象，再直接调用现装的 `y.g` 四次。每个输入恰好收到一次 `event_v3` 类别的 `test_package_download_state`。传入 `sign check error` 和对照文本 `fixture error` 时，状态均为 0，原因逐字保留。直接传入空字符串或 null 时，状态均为 1，未生成原因字段。两次进程输出逐字节一致。空值是直接调用的测试输入，手动更新完成方法在该条件下会跳过这两个调用。本轮未调用第二个事件方法，其字段名来自字节码核对。

对 23 个现有更新采集目录中的 24 份非空 `app*.log` 逐份查找，两种事件名、`fail_reason_download` 和 `sign check error` 均无文本匹配。这里的签名错误文本由对照程序显式传入，真实更新时的原因字段仍未取得。

原始数据位于 `reader_failure_event_20261202_205038`，成功记录 `control1.txt` 和 `control2.txt` 的 SHA-256 均为 `ac4b85cfeec23bb5d808aa4657b82ca44baccbc5e1df925a7292228b19cb0524`。将观察程序 DEX 与现装 APK 加入 CLASSPATH，运行 `app_process /system/bin ObserveUpdateFailureEvent` 可复测。[设备对照程序](../platforms/bytedance/tomato/python/android/ObserveUpdateFailureEvent.java)

### 2026-12-02 普通更新配置与原版下载完成方法的文件对照

`Sample verified`。在 Android 13 云手机上，独立测试应用加载现装阅读器的代码和资源，由原版更新组件完成初始化。两次新进程均读到同一组普通更新配置：源和目标在同一目录，分别为 `update.apk.part`、`update.apk`，签名不匹配处理已启用。04:16 真实更新的日志和已打开的文件描述符也记录了这个源文件名。该次路径移除后仍从描述符读到 153,523,611 字节，整包摘要与官方 7.4.7.32 留样相同。真实进程那一刻的配置值仍未直接测得。

在独立包名及其自己的存储中执行原版下载完成方法，分别记录返回后的文件状态和应用事件。两次使用完整官方升级包留样的试验均报告 `app_update/download` 的 `success=1`，临时文件消失，正式路径存在。此值描述下载完成回调，试验没有安装升级包。该组使用测试应用上下文，没有记录比较函数在回调内部取得的证书。先前单独测试比较函数时显式传入了阅读器包上下文；两组实验的结果不能直接互推。

另在两个新进程中，确认源、目标均缺失后调用原版完成方法。两次均报告 `success=0`，源、目标在返回后仍缺失。同一次回调依次生成的 `app_update/download.errorMsg`、`test_package_download_state.fail_reason_download`、`test_invitation_download.error_msg` 三处原因完全相同，均为测试应用的绝对源路径加 ` is not a file.`。测试接收器未向回调传入失败文本。这组结果可识别缺失文件分支；真实更新回调产生的错误字段仍未知。

本地采集为 `reader_regular_config_20261202_213736`。完整留样对照 `completed-1.txt` 与缺失文件对照 `missing-1.txt` 的 SHA-256 前缀分别为 `0f3065ef092e` 和 `534e815aa715`。归档观察程序默认只读普通配置，以 `am instrument --user 0 -w -e missingSource true local.reader.certprobe/.RegularUpdateConfig` 复测缺失文件事件。测试应用已卸载，设备上的临时留样已清除。[设备对照程序](../platforms/bytedance/tomato/python/android/update_certificate_context/RegularUpdateConfig.java)

### 2026-12-02 云手机跟踪文件删除的对照结果

`Sample verified`。在 Android 13 云手机上，于 shell 本地目录和阅读器外部文件目录分别创建独立临时子目录。每处开三个具名线程，各用 Java 的 `File.delete()` 删除自己创建的文件。每个线程从自身的 proc 记录核对线程名，并记录进程号、TID、设备号和 inode。六次删除均返回 true，六个路径随后均确认缺失。设备上的对照目录已清理。

同一份 Perfetto v25 轨迹收到了五条开始标记和五条结束标记。线程退出跟踪点成功启用，整份轨迹有 156 条退出记录；其中与这六个线程名称匹配的记录为零，与六个 TID 匹配的记录也为零。Perfetto 在轨迹内明确报告 `syscalls/sys_enter_unlinkat`、`syscalls/sys_exit_unlinkat`、`ext4/ext4_unlink_enter` 和 `ext4/ext4_unlink_exit` 均启用失败。采集期间读回的四个启用位也都为 0，轨迹缓冲区没有块覆盖或丢弃。另一次尝试在开始前即被设备的配置解析器拒绝，原因是不识别 `syscall_events` 字段。这些结果限定于本设备和本次配置。此途径未能把已知删除与线程关联，本轮没有重新下载升级包，真实更新的删除者仍未知。

私有记录为 `reader_unlink_control_20261202_222317_969456`，设备端与本地轨迹 SHA-256 均为 `f5268939c542cd6e7b0ddb0b0b737a7dfcb8691c180278f8c73f30af00012193`。使用 `python verify_ftrace_control.py --unlink <采集目录>` 可复算。缺失结束标记、缺少回执、重复 TID、摘要错误四个反例均被拒绝，原有调度对照入口也已回归。[具名线程对照程序](../platforms/bytedance/tomato/python/android/ObserveUnlinkThread.java) · [轨迹校验器](../platforms/bytedance/tomato/python/verify_ftrace_control.py)

### 2026-12-02 临时包路径消失与 Android 创建更新失败通知的先后

`Sample verified`。在云手机 7.2.5.32 阅读器的“关于番茄”页重新触发普通更新，临时允许通知。文件观察器在点击前就绪，采到 `update.apk.part` 的大小为 153,523,611 字节。阅读器前后的主进程 PID、UID 和进程启动时刻相同。系统事件缓冲区记录到 95 条更新进度通知入队事件，事件载荷中的发布方 UID 和 PID 均与主进程一致。该进程的同一线程对临时包路径两次记录清单第 840 行警告。

Android 活动通知记录包含阅读器包名、UID、更新渠道和正文“下载更新失败”。按设备时钟，系统创建这条通知的时间比最后一次解析警告晚 457.775 至 458.776 毫秒，比临时包路径消失晚 8.886 至 15.078 毫秒。时间界限计入路径检查区间、日志的微秒精度及通知创建时间的毫秒精度。此次采集没有保留下失败通知本身的入队事件，因此这条通知只能归到包和 UID；文件移除者和应用作出失败判定的时刻仍未知。

原始记录位于 `reader_enqueue_20261202_224055`。路径记录与失败通知快照的 SHA-256 前缀分别为 `22d3780c17d4`、`aadfbcd0893e`。运行 `python verify_reader_notification_timing.py <采集目录>` 可复算。首次清理时通知栏尚未呈现目标卡片；随后已单独清除失败通知，并核对通知权限、AppOps、空的阅读器活动通知列表和书城首页选中状态。[离线校验器](../platforms/bytedance/tomato/python/verify_reader_notification_timing.py)

### 2026-12-02 升级包证书比较和包名查询各自触发的清单警告

`Sample verified`。在 Android 13 云手机上，独立测试应用加载现装 7.2.5.32 阅读器的代码，对同一份 7.4.7.32 升级包先比较证书，再读取包名。设备端升级包 SHA-256 前缀为 `c2d33141`。五个新进程的现装包自身比较均返回 true，升级包比较均返回 false，随后包名查询均返回 `com.dragon.read`。

分别采集 main 和 system 缓冲区后，第 2、3、5 次在两个调用的起止标记之间，都分别记录到指向候选包的第 69、840 行警告，两条之前均有第 17 行重复权限警告。校验时要求相同 PID 和日志 TID，此设备日志里的 TID 与测试进程报告的线程号低 16 位一致。第 1 次比较区间只保留第 840 行。第 4 次缺两个中间标记。这两次均未计入完整样本。较早的合并缓冲区试验也有丢行。该结果说明两次不同的读取都能产生同样的警告。实际更新时两次解析各自的调用者、失败判定和临时文件的删除者仍待在阅读器进程中确认。

原始记录位于 `reader_parser_split_20261202_232520`，`main.log` 和 `system.log` 的 SHA-256 前缀分别为 `1523dc00023b`、`e6a9cbe5b4c6`。在测试应用中使用 `am instrument --user 0 -w -e markCandidateCalls true local.reader.certprobe/.ContextQuery` 可启用标记，默认模式仍只做证书对照。对每份返回值运行 `python verify_reader_candidate_calls.py <采集目录>/result-N.txt` 可独立复核。测试应用及其候选包副本已清理。[测试应用](../platforms/bytedance/tomato/python/android/update_certificate_context/ContextQuery.java) · [离线校验器](../platforms/bytedance/tomato/python/verify_reader_candidate_calls.py)

### 2026-12-03 普通下载完成回调自行报告升级包签名错误

`Sample verified`。在 Android 13 云手机上，独立测试应用使用现装 7.2.5.32 阅读器的普通更新配置，在自己的目录中执行原版下载完成回调。每次回调前核对输入 SHA-256，确认源文件存在、目标缺失、签名不匹配处理已启用。各次使用新进程和本地事件接收器。测试程序仅在“阅读器”组将更新组件的上下文字段设为通过 Android 取得的阅读器包上下文，回调仍在独立测试应用中执行。六次回调均未向组件传入失败文本。

| 查询使用的包上下文 | 输入文件 | 两次回调的结果 |
| --- | --- | --- |
| 测试应用 | 7.4.7.32 升级包 | `success=1`，源路径消失，目标与输入的 SHA-256 一致 |
| 阅读器 | 同一份 7.4.7.32 升级包 | `success=0`、`wrong_apk=true`、`apk_package=com.dragon.read`，源和目标均缺失 |
| 阅读器 | 7.2.5.32 现装 APK 副本 | `success=1`，源路径消失，目标与输入的 SHA-256 一致 |

失败组的两次回调中，`app_update/download.errorMsg`、`test_package_download_state.fail_reason_download`、`test_invitation_download.error_msg` 均记录 `sign check error`。同一测试入口的缺文件对照则记录源路径加 ` is not a file.`。首次准备缺文件对照时，ADB 创建的空目录归 shell 所有，测试应用无法确认目标缺失，回调未执行。移除空目录、由应用自行创建后，缺文件对照通过。

原始结果在 `reader_callback_reason_20261202_235415`，两份签名失败回执 `run-5-reader.txt`、`run-6-reader.txt` 的 SHA-256 前缀为 `2dba9f84f6ca`、`95c9f535548e`。复测时先运行缺文件对照以创建目录，将输入副本放入测试应用自己的 `files/update/update.apk.part`，使用 `am instrument --user 0 -w -e candidateContext reader local.reader.certprobe/.RegularUpdateConfig`；将参数值改为 `control` 可保留初始化时的查询上下文。成功组每次核对并移走正式输出后再做下一次。测试应用及设备暂存副本已清理。

对真实阅读器主进程的标准 Android 方法采样被系统拒绝，系统报告该版本未开放 shell profiling，输出为 0 字节。独立回调复现了具体失败原因及源、目标的状态，真实更新当次的事件内容与删除者仍缺直接记录。[设备对照程序](../platforms/bytedance/tomato/python/android/update_certificate_context/RegularUpdateConfig.java)

### 2026-12-03 真实更新中解析临时包与处理失败通知的线程

`Sample verified`。在云手机阅读器 7.2.5.32 的“关于番茄”页三次发起普通更新，保持通知权限原状。第一次没有采到目标包的解析警告。第二、三次均在同一个阅读器主进程记录到两次针对 `update.apk.part` 的清单第 69、840 行警告。同一次运行内的两条第 840 行日志都对应同一个非主线程；随后尝试发出失败通知 2131832594 的日志均来自主线程，通知当时已禁用。最后一条解析警告到失败通知日志的设备时间差分别为 525.781 和 470.412 毫秒。

第三次运行在第二条第 840 行警告前后的两份完整线程表中均读到 `/UpdateHelper3`。日志里的 16 位线程号只匹配到一个完整 TID，其 proc 启动时刻也一致。第一次警告前后的样本分别记录 `APM_io-task` 和 `/UpdateHelper3`，无法据此确定第一次警告发生瞬间的线程名。第二次运行中也观察到同一线程先后使用 `APM_io-task` 和 `/UpdateHelper2`。线程名按内核 comm 原样保留。采样间隙内的改名或短暂同号线程仍无法排除。实际失败原因字段和删除临时包的调用者仍未取得。

原始采集为 `reader_thread_capture_20261203_003236` 和 `reader_thread_capture_20261203_003727`；后者线程表及解析日志的 SHA-256 前缀分别为 `1192bc8e72e6`、`4f117b07616c`。可在设备上用 `sh observe_update_threads.sh <阅读器主进程PID>` 采集线程表，另行记录相同运行中 main 和 system 缓冲区的 PackageParser、UpdateHelper 日志。用 `python verify_reader_update_threads.py <采集目录>` 复核。实验结束后已恢复书城首页。[设备采集脚本](../platforms/bytedance/tomato/python/android/observe_update_threads.sh) · [离线校验器](../platforms/bytedance/tomato/python/verify_reader_update_threads.py)

### 2026-12-03 完成任务的执行器与主线程失败消息

`Sample verified`。现装 7.2.5.32 的 `classes15.dex` 中，更新组件初始化时优先使用配置提供的执行器；缺省时把前缀 `/UpdateHelper` 传给线程工厂并建立固定大小的池。下载完成入口 `a0.a(boolean, boolean)` 把 `a0$j` 提交给该执行器。其 `run()` 经过 `a0.t` 进入原版完成方法 `a0.S`。同一组件的消息处理器在初始化时绑定到主 Looper。

在 Android 13 云手机的独立测试应用里，从上述排队入口提交普通下载完成任务。使用阅读器包上下文查询完整 7.4.7.32 升级包的两次试验中，回调生成的三个事件分别在 `errorMsg`、`fail_reason_download`、`error_msg` 中记录 `sign check error`。同一测试应用中的两次缺文件对照在这三处均记录源路径加 ` is not a file.`。四次都使用新进程。每次三个事件均在同一条名为 `/UpdateHelper1` 的线程发出，其调用栈都有原版任务 `a0$j.run`。测试应用的主 Looper 均实际分派了发给原版更新处理器的消息 4，分派 TID 等于进程 PID。调用测试入口、发送事件和分派消息的三条线程互不相同。回调后测试源、目标均缺失。

本次对照解释了真实更新里观察到的后台解析和主线程失败通知。上述两个失败分支都能产生相同的线程及消息特征。真实更新当次的原因字段和删除者仍待直接观测。试验没有测量最后一个事件与消息分派的先后。

原始记录位于 `reader_queued_completion_20261203_015909`。两份完整升级包回执的 SHA-256 前缀分别为 `7269b457ad0d`、`c1d976d4b070`，两份缺文件回执为 `4fc065b03fe9`、`5fe8777adf06`。按前述输入准备步骤，在 `RegularUpdateConfig` 的 `am instrument` 命令中加 `-e queuedFailure true`，搭配 `-e candidateContext reader` 或 `-e missingSource true` 复测。默认配置、原直接调用及缺少失败输入的参数检查均已在设备上回归。测试应用和设备暂存文件已清除。[设备对照程序](../platforms/bytedance/tomato/python/android/update_certificate_context/RegularUpdateConfig.java)

### 2026-12-03 更新回调的错误正文进入阅读器默认日志缓存

`Sample verified`。核对云手机现装 7.2.5.32 与本地留样整包 SHA-256 均为 `2aebb1e9…`。在该版本的 `classes15.dex` 中，`ApplogServiceImpl.onEvent` 的七参数重载先判断服务是否就绪。未就绪时调用 Android 错误日志并写固定文本 `ApplogService not prepared!`，已就绪时把含事件 JSON 的参数转交给 `TeaAgent.onEvent`。这是事件服务的字节码路径。本次没有测量真实更新进程的服务就绪状态。

在云手机独立测试应用中显式注册阅读器写入器 `uj2.k`，以原版更新组件的排队入口触发四次失败，每次使用新进程。先从 `LogWrapper` 默认缓存读取级别 6 的两种精确匹配记录，再通过同一写入器发一条独立标签的对照错误。四次的两种初始计数均为零；写入后均能读到一条对照错误，且回调前后该计数均为一。

完整的 7.4.7.32 升级包在阅读器包上下文中检查时，两次回调均使标签 `UpdateHelper`、正文 `sign check error` 的缓存记录从零增至一；同次三个应用事件的原因字段均为该正文。两次缺文件回调的签名错误计数始终为零，三个原因字段均为源路径加 ` is not a file.`。仅对测试进程自己的缓存按标签、级别和正文计数；缺文件对照没有测量其他日志正文。真实阅读器更新当次的写入器及其缓存内容仍未直接取得。

私有采集为 `reader_cached_reason_20261203_022726`。两份升级包回执的 SHA-256 前缀为 `1707ed27c506`、`1ae974a8d244`，两份缺文件回执为 `23dd4ba95686`、`1be4c8bfd76f`。按上一节复测命令再传入 `-e captureReaderLog true` 可复现。关闭该选项的原入口及遗漏排队参数时的拒绝均已在云手机验证。测试应用与设备暂存副本已清理。[设备对照程序](../platforms/bytedance/tomato/python/android/update_certificate_context/RegularUpdateConfig.java)

### 2026-12-03 真实更新失败与默认日志文件大小的变化

`Sample verified`。在云手机的阅读器 7.2.5.32 中两次从“关于番茄”执行普通更新。Android shell 可以读取阅读器外部目录中最近修改的 `*__com.dragon.read__default.alog.hot` 文件的元数据。其权限为 0600，直接打开读取正文被拒绝。两次观察均未改变文件权限。

第一轮共取得 182 份元数据样本。合并采集保留了候选包解析警告，却遗漏了独立 UpdateHelper 采集器捕获的失败通知。随后一次独立的起始标记测试也未通过，在点击更新前结束。第二轮将 main、system 分开写到设备文件，main 只采集 UpdateHelper、ApplogService、ApplogServiceImpl 和窗口标记，system 采集临时包路径的 PackageParser 警告。

第二轮的首尾标记完整，主进程 PID、UID 和启动时刻在窗口前后一致。主采集和独立监听器记录到相同时间、PID、TID 的失败通知尝试，距本次最后一条第 840 行解析警告 508.600 毫秒。298 份文件样本的设备号、inode 和属主一致。15 秒静置期间采样大小不变，下一次在失败通知后观察到的文件增长为 25,469 字节，两次大小采样给出的保守区间为通知后 12.591926 至 13.267161 秒。所选应用标签在更新窗口中对 `sign check error`、` is not a file.`、`ApplogService not prepared!` 的文本匹配均为零。未取得默认日志正文，文件增长无法说明其中写入了哪种错误，也无法确认这次增长来自更新回调。

第二轮原始记录在 `reader_default_log_20261203_030638`，配套更新窗口为 `reader_thread_capture_20261203_030701`。元数据及 main 日志的 SHA-256 前缀分别为 `ea807f61c1dc`、`9ef407377cf7`。在空的 shell 临时工作目录中启动采集脚本，创建 `stop` 文件结束采样；可用 `python verify_reader_update_log_metadata.py <第二轮采集目录>` 复核两份相邻目录的记录。已返回书城，设备端临时采集目录已清理。[设备采集脚本](../platforms/bytedance/tomato/python/android/observe_update_log_metadata.sh) · [离线校验器](../platforms/bytedance/tomato/python/verify_reader_update_log_metadata.py)

### 2026-12-03 正式路径被目录占用时的完成回调与实机路径类型

`Sample verified`。独立测试应用在四个新进程中以阅读器包上下文执行现装 7.2.5.32 的普通下载完成回调。每次将同一份现装 APK 副本放在测试应用自己的 `update.apk.part`，源大小 186,613,854 字节，SHA-256 前缀 `2aebb1e9`。目标路径为空的两次回调均报告 `app_update/download.success=1`，源路径消失，正式包与输入哈希相同。中间两次先在目标位置创建含一个标记文件的非空目录，两次只收到一条 `app_update/download`，其中 `success=0`，没有 `errorMsg` 字段。回调后目标目录、标记文件以及原临时包都在，临时包哈希与输入相同。此前签名拒绝对照则生成三条含原因的事件并移除临时包。

另从云手机的“关于番茄”页发起一次普通更新。设备以 `stat` 分别查询临时包和正式路径，只在报错明确为路径缺失时记为 missing。11 组检查中，正式路径全部缺失，临时包在 5 组中为普通文件。阅读器在工作线程记录到临时包解析警告，506.063 毫秒后主线程记录失败通知尝试。通知前最后一组检查中源为普通文件、目标缺失；通知后 34.100 至 57.882 毫秒的第一组检查中两者均缺失（含微秒取整）。本次未采到测试中持续存在的占位目录，也没有看到失败后保留下来的源包。采样间的短暂目录、回调后的额外清理以及实际分支仍不能由这些文件状态确定。

独立对照位于 `reader_rename_completion_20261203_032809`，失败对照两份回执的 SHA-256 前缀为 `b76fee66fe56`、`e9b6936d5ddb`。运行直接完成入口时，使用现装 APK 副本、`-e candidateContext reader` 和 `-e blockRename true` 可复测目标占用；测试目录中的标记及源包要先清理再复测。实机采集为 `reader_thread_capture_20261203_033123`，`path-types` 摘要前缀为 `7f29bc04eccc`。在独立采集目录运行 `sh observe_update_threads.sh <阅读器主进程PID> --sample-path-types` 可记录两次 stat 的设备时间区间及结果。测试应用和副本已清理，阅读器已返回书城。[完成回调对照](../platforms/bytedance/tomato/python/android/update_certificate_context/RegularUpdateConfig.java) · [路径采样脚本](../platforms/bytedance/tomato/python/android/observe_update_threads.sh)

### 2026-12-03 完整下载完成回调中捕获的升级包解析警告组数

`Sample verified`。在云手机独立测试应用里，为 7.2.5.32 原版直接完成回调单独记录设备墙钟起止毫秒、单调时钟耗时和执行线程号。准备阶段的版本查询在计时之前。离线统计仅取调用区间内部的完整毫秒，按 PID、日志 TID、临时包路径和版本清单行号匹配。完整组依次由重复权限、queries 和无 action 警告组成。以下数量为捕获值。

| 输入与条件 | 回调结果 | 两轮各自捕获到的完整组 |
| --- | --- | --- |
| 7.4.7.32 升级包，阅读器包上下文 | 三处原因均为 `sign check error`，源和目标随后均缺失 | 2、2，行号 17、69、840 |
| 7.2.5.32 现装包副本，目标被非空目录占用 | 只报告 `success=0`，源包保留 | 1、1，行号 22、74、1299 |
| 同一现装包副本，目标为空 | `success=1`，正式文件与输入哈希一致 | 第一轮只捕获第 22、74 行，第二轮捕获 1 组 |

签名组和改名受阻组在回调之前均各捕获一次完整的准备阶段查询，已从表中扣除。缺文件回归在另一个新进程中完成。官方升级包和现装包的样本不同，日志还会丢行，因此组数本身无法唯一确定真实回调执行了哪个分支。

本轮在阅读器自身发起两次更新。第一次采到失败通知和路径消失，缺少目标包解析行。第二次在同一线程采到两条间隔 567.430 毫秒的候选包第 69 行警告，完整顺序为 17、69、17、69、840，失败通知日志缺失。另从已有实机样本 `reader_update_completion_20261202_010822/path_observer` 的原始记录重新复算：同一线程两组完整的 17、69、840 警告均早于同次失败通知，源路径也在通知前确认缺失。这与本次签名组的警告和文件状态一致；真实进程当次的错误字段仍未取得。

对照采集在 `reader_callback_parses_20261203_034149`，`parses.log` 的 SHA-256 前缀为 `a97c3ade02c3`。两次新实机记录分别为 `reader_thread_capture_20261203_034757` 和 `reader_thread_capture_20261203_035219`。在相应的直接回调实验中加 `-e timeDirect true` 并同步采集 system 缓冲区的 PackageParser 警告；用 `python verify_reader_completion_parses.py <含候选版本的回执> <parses.log>` 复算。未加计时参数的原入口已实机回归，测试应用和设备临时文件已清理。[计时入口](../platforms/bytedance/tomato/python/android/update_certificate_context/RegularUpdateConfig.java) · [离线校验器](../platforms/bytedance/tomato/python/verify_reader_completion_parses.py)

### 2026-12-03 相同 APK 内容、不同签名证书的下载完成与系统覆盖更新对照

`Sample verified`。在 Android 13 云手机上，以自建包 `local.reader.certprobe` 为已安装测试应用。两份 2.0 候选包来自同一份未签名 APK，唯一 ZIP 条目均为相同的二进制清单。两份成品各 8,279 字节，差异全部位于偏移区间 [4096, 8192) 的 APK 签名块内。apksigner 对 API 33 的 v3 验签均通过，两份证书指纹不同。一份与已安装测试应用同证书，另一份使用独立生成的测试证书。Android 包管理器在八个测试进程中取得的证书比较结果均符合预期。

在测试应用自己的包上下文中，使用原版下载完成回调对两种证书与两种目标路径状态做交叉对照，每种组合重复两次。目标为空的四次均报告 `success=1`，正式文件逐字节摘要与对应输入一致；目标位置有非空目录的四次均报告 `success=0`，临时包哈希保持。每轮只收到一条下载事件。七轮在回调时间窗内各捕获一条指向候选包的清单第 8 行警告；一轮的警告落在边界毫秒，未归入回调。该组只说明测试包上下文中的行为。真实阅读器包上下文的早前签名拒绝对照仍有三条带原因的事件。

随后在同一台设备上实际覆盖更新自建测试包。系统安装器对异证书包返回 `INSTALL_FAILED_UPDATE_INCOMPATIBLE`，读回已安装 APK 的 SHA-256 仍与初始测试应用一致。同证书包安装成功，安装后 APK 的 SHA-256 与该输入完全一致。已卸载测试包并清理设备采集目录，再次读回真实阅读器 APK 的 SHA-256 为 `2aebb1e9…`。本轮没有触发真实阅读器更新，实际失败事件正文仍未取得。

私有采集目录为 `reader_signer_pair_20261203_041538`。同证书、异证书成品的 SHA-256 前缀分别为 `301c1eacbc65`、`397211af492a`，二进制清单前缀为 `17b564899e26`。在该目录对 `fixture-aligned.apk matching.apk different.apk` 运行校验器可复算 ZIP 内容和签名块边界。平台判定记录在 `platform.json` 及两份安装命令回执中。[测试包清单](../platforms/bytedance/tomato/python/android/update_certificate_context/fixture/AndroidManifest.xml) · [签名块比对工具](../platforms/bytedance/tomato/python/verify_reader_fixture_signing_blocks.py)

### 2026-12-03 Android 13 常规覆盖更新签名预检

`Sample verified`。新增 `--compare-update INSTALLED.apk CANDIDATE.apk`，只读校验两个 base APK 在正式版 API 33 上的签名，读取已签名清单的包名。包名一致时，先比较完整当前签名者集合；单签名者还可通过候选包对已装证书的 `INSTALLED_DATA` 授权，或已装包对候选证书的 `ROLLBACK` 授权。轮换链和能力位取自该 API 选中的已验签 signer。退出码 0 为签名条件满足，1 为签名不兼容，2 为其他情况，输出给出原因。适用范围为同包普通应用的常规签名检查，版本码、共享 UID、系统发起的回滚及包管理器的历史兼容路径另有条件。[Android 13 安装检查](https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-13.0.0_r1/services/core/java/com/android/server/pm/PackageManagerServiceUtils.java) · [SigningDetails](https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-13.0.0_r1/core/java/android/content/pm/SigningDetails.java)

| 已装 APK 副本 → 候选 APK | 离线判定 | 对照 |
|---|---|---|
| 云手机 7.2.5.32 → 官方 7.4.7.32 | 不兼容 | 同包名，当前证书前缀分别为 `dad61dc4`、`1a5a8913`，两个方向均无对应授权 |
| 官方归档 7.2.5.32 → 官方 7.4.7.32 | 兼容 | 两包当前证书均为 `1a5a8913…` |
| 自建测试应用 → 同证书候选包 | 兼容 | 对应真机回执为 `Success`，安装后 APK 摘要与候选包一致 |
| 自建测试应用 → 异证书候选包 | 不兼容 | 对应真机回执为 `INSTALL_FAILED_UPDATE_INCOMPATIBLE`，拒绝后 APK 摘要与原包一致 |

后两项使用上一节的安装回执和样本。这次实验全部离线，真实阅读器更新回调的失败原因仍缺直接事件。原有默认模式和 `--installed-data` 用官方旧版回归，两种模式输出的 API 27、28、33 签名行一致。

从工作区根目录用 JDK 17、Android Build Tools 35.0.0 和 API 33 平台复跑。第一条 Java 命令对应表中第一行；将第一个 APK 换成 `_runtime_72532.apk` 可复跑第二行。最后一条命令从仓库内的测试清单和临时密钥生成 APK，覆盖双向轮换授权、API 34 和开发版轮换、无序多签名集合、异包名、未签名、损坏及缺失输入。[预检源码](../platforms/bytedance/tomato/python/android/ReadApkSignerHistory.java) · [回归测试](../platforms/bytedance/tomato/python/android/test_update_signers.py)

```powershell
$tools35 = '_android_sdk/build-tools/35.0.0'
$src = '_repo_stage/platforms/bytedance/tomato/python/android'
$installed = '_private_runtime/cloud_tomato_27043_20261117/tomato-7.2.5.32-gadget-27043.apk'
$candidate = '_private_runtime/reader_update_action_20261201_184728/candidate.apk'
java -Xmx128m -cp "$tools35/lib/apksigner.jar" "$src/ReadApkSignerHistory.java" --compare-update $installed $candidate
python -B "$src/test_update_signers.py" $tools35 _android_sdk/platforms/android-33/android.jar
```

### 2026-12-03 按阅读器进程核对真实更新的失败日志

`Sample verified`。在 Android 13 云手机的“关于番茄”页发起两次普通更新。第一轮独立日志采到候选包清单第 69 行警告，515.948 毫秒后，阅读器主线程尝试发出失败通知。另一路带关键字的四缓冲区监听漏掉该通知及结束标记，未用它统计缺失的正文。

第二轮按阅读器主进程 PID 流式采集 main 和 system 日志，采集时开放所有标签和级别，另一路单独监听更新组件和临时包解析警告。阅读器进程号及启动时刻在窗口前后一致。点击更新至采集结束之间，按 PID 采集的记录中有 115 行带时间和标签的日志。两路都捕获到指向临时升级包的第 69、840、69、840 行警告，均来自同一工作线程，且逐条时间、进程、线程和正文一致。最后一条警告后 542.664 毫秒，两路均记录到主线程尝试发出编号 2131832594 的失败通知。当时通知已禁用。

在这 115 行中，`sign check error`、` is not a file.`、`wrong_apk`、`fail_reason_download`、`test_invitation_download`、`ApplogService not prepared!` 的文本匹配数均为零。独立监听器可以验证两路共有的事件，无法证明日志系统保留了所有应用事件。此前独立测试应用的原版回调在签名不匹配时报告了具体原因；本次真实更新的回调原因仍缺直接记录。已核对阅读器返回书城首页。

另在同一云手机的两个独立进程上，对签名测试包各执行一次包信息查询和一次旧式证书查询。两次均得到正确包名，前者签名数组未设置，后者读到一张证书。`pm` 跟踪位为 `0x40000`，Perfetto 的 Android 日志数据源记录到八个调用标记，但全部 ftrace 数据中没有 print 事件，轨迹统计报告丢弃两个数据块。无法由该轨迹辨认真实调用点；此前已核对的阅读器签名比较和失败后的取包名调用还都使用了 `GET_SIGNATURES`。对照轨迹摘要前缀为 `5ccc21587d9d`。

有效实机采集为 `reader_pid_window_20261203_051436` 和 `reader_thread_capture_20261203_051438`，进程日志 SHA-256 前缀为 `139ef81ea73b`。从工作区根目录执行下列命令可复算。校验器在临时副本中识别出加入的一条错误正文，并拒绝遗漏失败通知、进程号变更、启动时刻变更和摘要不符的样本。[离线校验器](../platforms/bytedance/tomato/python/verify_reader_process_log.py)

```powershell
python -B _repo_stage/platforms/bytedance/tomato/python/verify_reader_process_log.py _private_runtime/reader_pid_window_20261203_051436 _private_runtime/reader_thread_capture_20261203_051438
```

### 2026-12-03 原版更新回调分派失败消息与交付原因的先后

`Sample verified`。从云手机现装 7.2.5.32 副本提取 `classes15.dex`，SHA-256 前缀为 `281913a71c0d`。用 Android SDK 的 `apkanalyzer dex code` 查看 `com.ss.android.update.a0` 的 `S(ZZLcom/ss/android/update/x$b;)V`。普通下载完成路径先检查临时文件；文件检查失败会尝试删除该路径并构造路径加 ` is not a file.` 的原因。文件存在且证书比较返回 false 时，回调写入 `wrong_apk=true` 并再次读取包名。随后检查签名不匹配处理开关；该开关开启时才尝试删除临时文件并设置 `sign check error`。两处删除调用都没有检查返回值。普通路径还会检查正式目标是否为文件；最终状态为失败且未取消时，先调用 `sendEmptyMessage(4)`，随后通知状态监听器，再将 `errorMsg` 交给事件服务。有监听器的同步段内若发生未处理异常，异常处理器释放锁并重新抛出。投递消息 4 本身不携带原因正文。

在 Android 13 云手机的独立测试应用中使用原版排队入口，按缺文件、官方升级包、缺文件、官方升级包的顺序运行，每次为独立新进程。升级包只放入测试应用自己的目录，每次回调前核对 SHA-256 为 `c2d33141…`。用设备同一单调时钟分别记录主 Looper 开始分派消息 4 的时刻，以及本地事件接收器进入七参数回调的时刻。四次分派均在主线程，三个事件均来自同一个执行原版完成任务的工作线程。表中是事件接收器入口相对分派开始的微秒数。

| 输入及轮次 | app_update/download | test_package_download_state | test_invitation_download |
|---|---:|---:|---:|
| 缺文件 1 | +148.502 | +412.615 | +1174.065 |
| 官方升级包 1 | +26.241 | +287.134 | +1706.622 |
| 缺文件 2 | +151.132 | +359.105 | +927.342 |
| 官方升级包 2 | +24.411 | +288.464 | +1808.384 |

升级包组的三个原因字段均为 `sign check error`，缺文件组均为路径加 ` is not a file.`。两种失败同样能先分派消息再交付原因。这里测到的是独立测试应用的 Looper 和事件接收器；四个时差样本不能用来判别真实阅读器的错误。默认配置入口也已运行成功。测试应用已卸载，设备暂存副本及测试应用外部目录已清除，阅读器已安装 APK 的 SHA-256 仍与现装留样一致。

私有目录为 `reader_update_cfg_20261203_052807`。两份升级包回执摘要前缀为 `a6ecbbbeedea`、`bec48de0c781`，两份缺文件回执为 `da100aa39723`、`251d386e7859`。在上文测试应用的 `RegularUpdateConfig` 入口组合 `-e queuedFailure true` 和 `-e missingSource true` 或 `-e candidateContext reader` 复测。在该采集目录将 `missing1.txt candidate1.txt missing2.txt candidate2.txt` 作为参数传给 `verify_reader_failure_dispatch.py` 可复算纳秒差值。[设备端计时](../platforms/bytedance/tomato/python/android/update_certificate_context/RegularUpdateConfig.java) · [回执校验器](../platforms/bytedance/tomato/python/verify_reader_failure_dispatch.py)

### 2026-12-03 客服服务记录与阅读器默认日志缓存的读取路径

`Sample verified`。核对云手机现装 APK 的整包 SHA-256 与 `2aebb1e9…` 留样一致。从书城打开设置，“关于番茄”提供版本号、检查更新及协议等入口。在“反馈与帮助”打开的客服中心，进入“服务记录”的“更多”。“进行中”和“已完成”均显示“当前列表中什么都没有哦”。这组用户可见页面没有展示更新失败正文或本地日志导出入口。本轮未提交客服反馈，也未重新下载升级包。已恢复书城。两张服务记录截图的 SHA-256 前缀分别为 `55db831c8946` 和 `4655d55221a1`，私有目录为 `reader_local_diagnostics_20261203_054434`。

对现装 APK 根目录的 27 个 DEX 检查指令操作数。私有方法 `LogWrapper.getCachedLogRecordByBiz(String)` 只有一个定义，发现三处直接调用，均位于两个 `LogWrapper.printLog` 重载中。该方法名的精确字符串加载指令为零。在上一轮独立测试 APK 上运行同一工具，结果为零处直接调用、一处精确字符串加载，与测试程序按名称反射调用的源码对应。计数只覆盖 APK 自带 DEX 中的这些指令形式。

反汇编显示，日志写入器就绪且列表非空时，`printLog` 可以把列表交给 `consumeCacheRecords`。转交层使用 `ServiceManager` 提供的服务。APK 内的组件实现先调用 `toArray` 快照，再清空原列表。此版 `enableLogCacheLockOpt()` 固定返回 true，组件随后向后台投递任务；任务逐条取出级别、标签及 `getFullMsg()` 的结果交给写入器。先前独立测试进程读到的内存缓存会随此流程清空，本轮未观测真实更新时写入器的就绪状态或实际输出。官方旧版与云手机样本的 `classes4.dex`（缓存）和 `classes5.dex`（后台任务）分别逐字节相同，包含服务转交层的 `classes3.dex` 整体摘要不同。

以下是从工作区根目录复跑扫描的命令，需 JDK 17 和 Android SDK Command-line Tools 随附的 dexlib2 3.0.3、Guava 31.1。将 APK 参数替换为上一轮自建的 `probe.apk` 可复核反射对照。[只读 DEX 扫描器](../platforms/bytedance/tomato/python/android/ScanLogCacheReaders.java)

```powershell
$libs = '_android_sdk/cmdline-tools/latest/lib/external'
$cp = "$libs/com/android/tools/smali/smali-dexlib2/3.0.3/smali-dexlib2-3.0.3.jar;$libs/com/google/guava/guava/31.1-jre/guava-31.1-jre.jar"
$scanner = '_repo_stage/platforms/bytedance/tomato/python/android/ScanLogCacheReaders.java'
java -Xmx192m -cp $cp $scanner _private_runtime/cloud_tomato_27043_20261117/tomato-7.2.5.32-gadget-27043.apk
```

### 2026-12-03 原版更新错误从缓存交付到后台写入器

`Sample verified`。在 Android 13 云手机的独立测试应用中，使用现装 7.2.5.32 的普通更新回调和日志处理器，在测试进程的默认缓存中产生记录。回调结束后通过同一日志入口追加一条结束标记，逐条记下快照中截至该标记的级别、标签和 `getFullMsg()`。测试程序显式调用现装组件 `consumeCacheRecords` 并提供本地测试写入器，保留原版的快照、清空及后台投递逻辑。交付前确认同一列表含结束标记对象；从写入器第一条回调到收到结束标记，每次均检查该对象已从原列表移除，并按顺序核对每条记录的三个字段。这里只检查已观察到的记录及该对象。

四轮各用一个新进程。签名组均先复核测试应用目录中的官方升级包摘要 `c2d33141…`，查询使用阅读器包上下文。两次原版回调都报告 `sign check error`；写入器分别收到截至标记的 14 条记录，其中各有一条级别 6、标签 `UpdateHelper` 的签名错误。其完整正文以 `【LogDelayed->` 开头，以 `】sign check error` 结束，和同一条缓存记录的格式化正文逐字相等。缺文件组两次各收到 12 条记录，签名错误均为零，应用事件仍报告路径加 ` is not a file.`。四轮的交付线程均区别于主线程和调用缓存处理方法的线程；交付后回读的控制错误及签名错误计数均为零。

这四轮同样记录了主 Looper 开始分派消息 4 和首个失败原因事件的时刻。签名和缺文件各有一次事件先到，分别早于分派 0.666 和 0.666 毫秒（按毫秒取三位小数）；另一次均为分派先到。投递失败消息后，两条线程的实际先后可变。本轮使用测试接收器，真实阅读器当次选择的写入器、是否写盘及其失败原因仍缺直接记录。

私有回执位于 `reader_cache_delivery_20261203_061956/final`。签名组回执的 SHA-256 前缀为 `510e8a178089`、`b4b09a506902`，缺文件组为 `aa674f596e1e`、`5d008284b645`。在上述测试应用排队失败及缓存采集入口加 `-e deliverReaderLog true` 复测。对四份回执运行 `verify_reader_failure_dispatch.py --cache-delivery missing1.txt candidate1.txt missing2.txt candidate2.txt` 可复核。默认入口、原缓存入口和缺少前置选项的参数拒绝均已实机验证。测试应用、设备暂存升级包及测试应用的外部目录已清理；阅读器安装包摘要与实验前相同。[设备测试](../platforms/bytedance/tomato/python/android/update_certificate_context/RegularUpdateConfig.java) · [回执校验器](../platforms/bytedance/tomato/python/verify_reader_failure_dispatch.py)

### 2026-12-03 真实更新失败后的延迟错误日志窗口

`Sample verified`。在 Android 13 云手机从“关于番茄”两次执行普通更新。首轮独立监听器保留了临时包警告，遗漏失败通知，该轮未计入正文统计。第二轮按阅读器主进程 PID 采集 main、system 两个缓冲区的全部标签和级别，并分别独立监听 main 的 UpdateHelper 和 system 的 PackageParser。更新窗口中有 121 条带时间和标签的进程日志。四条针对临时包的警告及主线程的失败通知尝试在两路逐条匹配；最后一次解析警告到通知相隔 446.836 毫秒。

第二轮在恢复书城时一次 ADB 活动查询失败，驱动已保存窗口和两份独立监听日志，外层采集器保存了完整进程日志及摘要，但遗漏正常结束元数据。随后恢复书城并再次读取进程号、启动时刻和设备 UTC 偏移，均与运行前一致。在单独的 `rechecked` 目录复用原始日志字节，以进程日志最后一条带时间的记录作为保守结束时间。该记录比原更新窗口结束晚 34.196439 秒，延长区间实际读到 177 行。末次核对的现装 APK 摘要仍为 `2aebb1e9…`。

新增离线选项只统计阅读器进程中级别 E、标签 UpdateHelper、正文符合已测格式的记录。普通正文需来自最后一次解析的日志线程号，输出时间处于最后一次警告至失败通知之间。对于延迟正文，输出可在其后并来自后台线程，正文中的毫秒区间必须能全部落在警告和通知之间，且原始时间不能晚于输出时间的毫秒。时间比较使用设备观测到的 `+0800`。前缀为 12 小时制，匹配只说明某个上午或下午的解释与该运行一致，单凭前缀无法排除同日相隔 12 小时的旧记录。两类匹配在有效样本中均为零。观察范围为系统日志，不能据此确定私有日志或真实回调事件的正文。

有效进程记录为 `reader_pid_window_20261203_064714`，原始 `rows` 的 SHA-256 前缀为 `709eb6c48e64`。独立记录为 `reader_thread_capture_20261203_064718`。从工作区根目录运行以下命令复算。新增测试覆盖正午与午夜、UTC 偏移、毫秒边界和不同标签、级别、线程的对照；旧入口对原有采集仍返回 115 行、4 条匹配解析警告、542.664 毫秒。[校验器](../platforms/bytedance/tomato/python/verify_reader_process_log.py) · [回归测试](../platforms/bytedance/tomato/python/test_check_reader_delayed_errors.py)

```powershell
python -B _repo_stage/platforms/bytedance/tomato/python/verify_reader_process_log.py --delayed-errors _private_runtime/reader_pid_window_20261203_064714/rechecked _private_runtime/reader_thread_capture_20261203_064718
```

### 2026-12-03 默认 ALog 写入器向 Android 系统日志输出的条件

`Sample verified`。云手机现装 7.2.5.32 的默认写入器通过 `ALog.isInitSuccess()` 判断就绪，将日志交给 `ALog.println` 的 `MSG` 路径。入口检查应用的 ALog 关闭开关、级别、标签过滤和配置。`ALog.setDebug(boolean)` 同时设置 Java 层标志并调用底层 `Log.setSyslog`，已有主线程写入实例时也更新该实例。扫描 27 个 DEX，找到五处直接调用 `ALog.setDebug` 的指令。其中 `uj2.w.s` 和 `uj2.w.y` 都使用 `oy.a.b(context)` 的返回值，该函数在 `Logger.debug()` 为真或渠道名等于 `local_test` 时返回真。真实更新当时的运行值及其他调用点是否执行仍未知。

在 Android 13 云手机上安装独立测试应用，从现装 APK 加载日志代码，使用样本自带的 arm64 `libalog.so`，在测试应用自己的目录初始化 ALog。运行时工厂返回 `com.dragon.read.component.base.NsBaseDependImpl$b`。四个新进程都测得初始化前写入器未就绪、初始化后初始 debug 为 false。每个进程依次设置 false、true、false，核对写入器就绪、debug 标志符合设置、级别 6 的 `UpdateHelper` 标签能通过过滤。每阶段在同一线程调用同一写入方法并同步刷新，测试输入固定为 `sign check error`，前后各写一条有运行编号的 Android 直接日志。

每轮仪器测试结束后在同一个设备 shell 立即回读 main 缓冲区，逐行核对进程、线程、级别、标签、正文和首尾顺序。四轮都捕获六条直接标记，写入器的输出只出现于中间阶段，每轮分别为 0、1、0 条。早先泛用测试标签的首次事后回读缺少对照，另一次合并流监听也缺结束标记，两者均未计入。这组结果解释了关闭系统输出时延长 logcat 采集的局限。错误文字由测试程序传入，本轮没有触发阅读器真实更新，也没有验证实际落盘正文。

私有采集为 `reader_writer_route_20261203_070045/exact`，按顺序四份回执的 SHA-256 前缀为 `4f9a6c012d97`、`ca8c1349d82f`、`77c042af6b4e`、`7a02db9ad81b`。测试包使用本目录清单与 Java 源码，另包含出自同一留样的 `lib/arm64-v8a/libalog.so`。构建时使用 API 33、Build Tools 35.0.0 和独立测试证书。用下列命令获得单轮回执；四轮需分别运行并存成不同文件。在本地用 `verify_reader_writer_visibility.py run1.txt run2.txt run3.txt run4.txt` 复核。测试应用已卸载，阅读器已安装 APK 的 SHA-256 与原留样一致。[设备端对照](../platforms/bytedance/tomato/python/android/alog_writer/WriterProbe.java) · [回执校验器](../platforms/bytedance/tomato/python/verify_reader_writer_visibility.py)

```powershell
adb shell 'am instrument --user 0 -w local.reader.writerprobe/.WriterProbe; logcat -b main -d -v epoch,usec -s ReaderWriterProbe:E UpdateHelper:E' > run1.txt
```

### 2026-12-03 现装渠道与 ALog 初始化条件的实机对照

`Sample verified`。在 Android 13 云手机的独立测试应用中，以阅读器包上下文直接读取现装 7.2.5.32 的 `assets/ss.properties`，其中 `meta_umeng_channel` 为 `update_64`。同一上下文传给原版属性读取器和新建的 `SingleAppContext`，两者分别返回 `update_64`。字节码显示，`SingleAppContext.getChannel()` 优先返回非空的运行时模拟渠道，否则返回初始化的渠道。测试在自己的进程注册新建的公共上下文服务，并核对原版判断函数使用的查询入口返回同一个对象。

四次独立进程均测得初始 `Logger` 级别为 4，渠道与 `local_test` 的比较为假，供 `uj2.w.s` 和 `uj2.w.y` 使用的原版 ALog 初始化条件也为假。只在测试进程依次设为 4、3、2，`Logger.debug()` 和初始化条件均依次返回假、真、真；恢复 4 后条件再次为假。原有写入器测试另起新进程复测，系统输出关闭、开启、再次关闭时分别捕获 0、1、0 条目标错误。

现装包 27 个 DEX 中有两处直接调用 `Logger.setLogLevel(2)`。`ZLinkHelper.c` 需要主进程且上述条件已为真；`i81.a.c` 的方法体直接设为 2，其两个直接调用处分别检查 `DebugManager.isDebugBuild()` 和一项配置读取值是否等于字符串 `true`。本轮没有执行真实更新，也没有读取真实更新进程中的模拟渠道、日志级别或 ALog 最终状态。

原始回执位于 `reader_log_gate_20261203_073810`，四份渠道测试回执 SHA-256 前缀依次为 `b2877ac2cebc`、`855a941c8ffb`、`3aa61c6fd759`、`6258aba62af5`。使用上一节的测试包构建流程，按以下命令各启动一次新进程并分别保存回执。在采集目录用 `verify_reader_writer_visibility.py --gate run1.txt run2.txt run3.txt run4.txt` 复核。测试应用已卸载，阅读器安装包摘要仍与留样一致。[设备端对照](../platforms/bytedance/tomato/python/android/alog_writer/WriterProbe.java) · [回执校验器](../platforms/bytedance/tomato/python/verify_reader_writer_visibility.py)

```powershell
adb shell am instrument --user 0 -w -e inspectGate true local.reader.writerprobe/.WriterProbe > run1.txt
```

### 2026-12-03 现装阅读器的构建标志与 TTNet 默认日志等级

`Sample verified`。在 API 33 云手机上从三个新建的 shell 进程加载现装 7.2.5.32 APK。每次原版 `DebugManager.isOfficialBuild()` 返回 true、`isDebugBuild()` 返回 false。后者的实现对前者取反，因此上节所述调试构建分支的条件在三次测试中均为假。这两个值表示代码中的构建标志，APK 签名身份需单独核验。

三次 `TTNetInit.getEnv()` 都返回 `RELEASE`。调用 `i81.a.b(Context)` 前后的 `Logger.getLogLevel()` 都是 4。探针的 `ContextWrapper` 统计获取指定配置的调用，三次正常入口的计数均为 0。紧接着直接调用配置读取函数 `i81.b.b(Context)`，每次均在请求私有模式的 `ttnet_debug_setting` 时被探针截获一次。样本字节码显示，非 RELEASE 环境才进入配置分支，仅当 `log_switcher` 为字符串 `true` 时将级别设为 2。此次未测量实际阅读器进程的环境、私有配置值或日志级别，也未捕获真实更新失败事件。

在与设备 SHA-256 相同的留样上，用 dexlib2 逐个检查 27 个顶层 DEX。找到一处直接调用 `getEnv` 的指令，位于 `i81.a.a()`。未找到直接调用 `TTNetInit.setEnv(ENV)` 的 DEX 指令。对其 `env` 字段的两次直接写入分别位于 `TTNetInit.<clinit>`（赋值 RELEASE）和 setter 本身。该扫描覆盖静态指令中的显式引用，无法从中确定通过反射、JNI 或动态加载代码进行的写入。[DEX 扫描器](../platforms/bytedance/tomato/python/android/FindTTNetEnvironmentUses.java)

首次独立运行只输出两个构建标志，退出码 137。设备 crash 缓冲区记录了 `TTNetInit.<clinit>` 中的 Handler 因 Looper 为空而抛出空指针异常。只加 `Looper.prepareMainLooper()` 后，三次测试都返回 0 并输出全部观测值，但 TTNet 在通过反射查找 Activity 时仍打印空指针异常。再调用 `ActivityThread.systemMain()` 初始化独立进程的框架上下文，三个新 PID 都得到相同的构建标志、环境、日志等级和访问次数，每份回执只有预期的八行。两组测试结束后均已移除临时 DEX，组内前后阅读器主进程 PID 相同，已安装 APK 的 SHA-256 与本地留样一致（`2aebb1e98f96…`）。

私有目录 `reader_debug_inputs_20261203_080936` 下的 `run1.txt` 为最初的不完整输出，`looper_20261203_081619` 保留带有查找 Activity 异常的三份回执。最终三份回执为 `framework_20261203_082152/run1.txt` 至 `run3.txt`，SHA-256 前缀依次为 `7419efe823cf`、`12ae4f1ef6e0`、`703b14b369cc`。

复测时用 API 33 的 android.jar 编译设备探针，用 D8 转为 DEX。在设备 shell 设置 `CLASSPATH` 为临时探针 DEX 与已安装阅读器的 base.apk，以冒号分隔，依次执行三次 `timeout -k 2 20 app_process /system/bin ObserveReaderLogPrerequisites`。主机扫描使用 JDK 17，以 dexlib2 3.0.3 和 Guava 31.1-jre 为 classpath，运行 `java -Xmx256m -cp <classpath> FindTTNetEnvironmentUses.java <sample.apk>`。[设备探针](../platforms/bytedance/tomato/python/android/ObserveReaderLogPrerequisites.java)

### 2026-12-03 真实更新中的 Binder 跟踪与已知包管理器查询对照

`Sample verified`。在 API 33 云手机上，从独立 shell 进程直接调用系统 `IPackageManager.getPackageInfo`，用 `GET_SIGNATURES` 查询主用户的现装阅读器，每次核实返回的版本码为 72532。对照程序以 `elapsedRealtimeNanos()` 分别记录三次同步调用的起止时间，同时输出调用线程号。Perfetto 请求采集 Binder 事务发送、接收和 Android 日志。按调用时间窗、发送线程、非回复事务及 `system_server` 目标进程进行匹配。

短对照的 Binder 发送、接收各有 288、295 条，开始标记可见，结束标记缺失。在阅读器“关于番茄”页打开“检查更新”，在确认“现在升级”前再次运行同一对照。覆盖下载初段的 100 秒轨迹首尾标记均可见，Binder 发送、接收各有 1152、1160 条。两次采集各有三个查询窗口落在 Binder 事件的时间跨度内，均未匹配到上述事务，含 Binder 事件的 CPU 编号都是 2、3。首次主机回执解析因未兼容换行而中止，未点击更新；改为逐行解析后的两批结果计入以上统计。

同一次下载超过首段轨迹的 100 秒窗口。在稍后启动的续采中，第三个独立进程再次查询三次，设备跟踪时钟为 boot，查询组的结束标记可见，开始标记缺失。续采记录了 6085 条发送、6138 条接收，查询窗口内仍无匹配。三组共九次已知查询都实际返回了版本码，这台设备上的这些轨迹无法用于排除真实更新中的包信息查询。

点击“现在升级”前的设备时标至失败通知尝试为 746.613 秒。续采最后一次读到传输文件时为 153,501,696 字节。随后同一进程一条线程报告解析 `update.apk.part` 的清单第 69 行警告，另一条线程在 959.810 毫秒后尝试发出失败通知（通知已关闭）。Perfetto 的 Android 日志和两个独立 logcat 缓冲区对这两条记录的 PID、TID、正文、微秒时间一致。前后 Android 安装会话清单逐字节相同，主进程 PID 及现装包摘要保持，界面已恢复书城。真实回调内部失败原因未取到。

本轮观察脚本成功打开了临时包，但其外部命令用 `/proc/self/fd/3` 取元数据和摘要时均失败，没有本次升级包的整包摘要。已在私有脚本改为打开文件的 shell 自身的 `/proc/$$/fd/3`，用同设备三字节文件验证删除前后链接数从 1 到 0、长度保持 3，删除后读得已知 SHA-256。此次修正仅在对照文件上验证。

私有采集目录为 `reader_binder_20261203_152400`。三段独立轨迹的 SHA-256 前缀依次为 `90af4a79872f`、`3fc274901bed`、`b3f158f83993`。在安装了 Perfetto Python protobuf 定义（perfetto 0.16.0）的环境运行 `python verify_reader_binder_queries.py <采集目录> control`，将末参数改为 `update` 或 `tail` 可核对另两组。校验器复核文件 SHA-256，报告两个控制标记是否存在。一份真实轨迹副本加入一条匹配事务的正例及方向、线程、目标、时间四种反例均通过。[设备查询对照](../platforms/bytedance/tomato/python/android/ObservePackageInfoBinder.java) · [离线校验器](../platforms/bytedance/tomato/python/verify_reader_binder_queries.py)

### 2026-12-03 更新签名比较、错误分支与 Manifest 警告

`Sample verified`。从与云手机现装包 SHA-256 相同的 7.2.5.32 APK（`2aebb1e98f96…`）扫描全部 27 个 DEX。更新组件 `com.ss.android.update.a0.S` 对普通源路径只直接调用一次 `com.bytedance.common.utility.g.c(Context,String)`。该方法读取候选归档和现装包各自的 `PackageInfo.signatures`，使用 API flags 64（`GET_SIGNATURES`），逐项调用 `Signature.equals`；至少一对相等时返回 true，否则返回 false。

扫描到的 `a0.S` 在该结果为 false 时设置 `wrong_apk=true`，继续读取候选 APK 包名。若拒绝签名不匹配的配置位为真，方法删除源文件、写 `UpdateHelper: sign check error`，并将同一正文作为回调原因。对同一版样本的五次独立进程调用原版比较函数，现装 APK 比较为 true；官方 7.4.7.32 升级包比较为 false，读取到的包名仍是 `com.dragon.read`。结果 2、3、5 的日志标记、警告顺序和比较回执由离线校验器完整复核；结果 1、4 标记或日志不完整，不纳入验证。候选包 SHA-256 为 `c2d331411e770c8b0973e9426b86990ec3426440b311478c2fefcf6a45896236`。

两份官方签名样本的轮换历史为 `c6bbd352…` → `1a5a8913…`，旧证书具备 installed-data 能力。官方归档 7.2.5.32 因此可升级到官方 7.4.7.32。云手机已装 APK 的 SHA-256 为 `2aebb1e98f96…`，证书为 `dad61dc4…`，apksigner 显示其没有有效轮换链。该 APK 与本地 gadget 留样摘要相同；与官方 7.2.5.32 逐项比对时，27 个 DEX 中的 `classes3.dex`、签名及两个额外 native-library 条目不同。更新目标的拒绝可由现装包被不同证书重签解释，官方两个版本本身保留了可升级的签名链。

Manifest 第 69 行 `queries` 警告也会在返回 true 的现装 APK 比较中出现，候选包比较和随后独立的包名读取中也会出现。因此它记录的是 Android 对该 Manifest 节点的解析警告，不能单独说明证书比较失败。结合真实更新捕获到的第 69、840 行解析警告与失败通知时序，以及真实包安装时 `INSTALL_FAILED_UPDATE_INCOMPATIBLE` 的证书错误，应用内签名拒绝是现有证据最吻合的解释；真实更新当次比较函数的返回值和回调原因仍没有直接捕获。

可在 JDK 17、Android SDK 的 dexlib2 3.0.3 及 Guava 31.1-jre 下运行 `java -Xmx384m -cp <classpath> ScanReaderSignatureCheck.java <sample.apk>`，复核方法体、调用点及标志值。原始对照为 `reader_parser_split_20261202_232520` 的 `result-2.txt`、`result-3.txt`、`result-5.txt`，SHA-256 前缀依次为 `0742d47f7fe8`、`aa10283f177f`、`2cb5221ee7fb`。从工作区根目录运行 `python verify_reader_candidate_calls.py <结果文件>` 可复算。[DEX 扫描器](../platforms/bytedance/tomato/python/android/ScanReaderSignatureCheck.java) · [回执校验器](../platforms/bytedance/tomato/python/verify_reader_candidate_calls.py)

### 2026-12-03 实际应用内更新的签名返回值与错误事件

`Sample verified`。在 API 33 云手机的现装 7.2.5.32 进程中，使用已安装 Gadget 的 Frida 17.24.3 端点观察一次正常应用内更新。Frida hook 调用并返回原方法结果，不替换参数或结果。实际下载窗口为 360.166 秒，主进程 PID 前后相同，升级临时文件最后记录为 153,523,611 字节。

`com.dragon.read` 上下文对 `update.apk.part` 调用原版 `com.bytedance.common.utility.g.c(Context,String)`，该调用在同一线程于 479.331544 毫秒后返回 `false`。同线程 477.511974 毫秒后调用原版 `Logger.e("UpdateHelper", "sign check error")`。再过 1.916756 毫秒，更新组件 `a0.f1(JSONObject,String,Object)` 实际写入 `errorMsg="sign check error"`。这次运行直接闭合了签名比较返回值、错误日志调用和回调错误字段三者之间的联系；该错误没有出现在 Android logcat 的同一窗口记录中，Frida 观察到了 Logger 方法调用。

更新完成后，设备记录到失败通知 2131832594 的禁用投递尝试，时间在最后一条候选包解析警告之后 454 毫秒。安装器活动数为零，前后包管理会话相同。设备上安装的 APK SHA-256 仍以 `2aebb1e98f96` 开头，阅读器章节页及版本提示已恢复。私有原始 hook 回执、app log、system log 和更新窗口校验 JSON 的 SHA-256 前缀依次为 `34131a4a75e0`、`2e3f656eba28`、`e0685068a14a`、`6345f12cc6e7`。运行 `python verify_reader_update_completion.py <采集目录>` 可复核完整下载、解析、通知与安装会话结果。[运行时观察 hook](../platforms/bytedance/tomato/python/android/ObserveUpdateSignatureGate.js) · [脱敏回执](../platforms/bytedance/tomato/evidence/reader_update_signature_gate_live_20261203.json)

完整目录窗口由 `python verify_reader_update_completion.py <采集目录>` 校验。原始 hook 和日志保留于私有试次 `reader_live_signature_20261203/live-20261203_192902` 与 `reader_update_completion_20261203_192911`。公开回执不含 PID、TID 或设备地址。

### 2026-11-29 单核实例关机时的来宾执行状态

证据等级为 `Sample verified`。已核对下节所述失败实例的 `first_boot.log` 文件哈希。来宾在虚拟机日志时钟 20.998 秒、21.059 秒分别记录 `vboxguest` 和 `vboxsf` 驱动加载成功，后者标明 Linux 内核为 4.4.146。关机时唯一的 vCPU 留下了寄存器和全局描述符表快照：第 1201 行的代码段选择子为 `0023`，低两位为 3，表索引为 4；第 1269 行的对应描述符为 32 位、特权级 3 的代码段。因此在关机快照对应的瞬间，来宾已经处于用户态。该快照没有给出进程名，无法确认 Android 框架或 ADB 服务的状态。

成功样本有独立的来宾证据：`reader_cold_start_20261129_0051/startup.log` 第 760 行由 ActivityManager 记录 `Finished processing BOOT_COMPLETED for u0`。下次已有设备连接时，可用 `adb -s $serial logcat -b events -b system -v threadtime -s boot_progress_start:I boot_progress_system_run:I boot_progress_pms_ready:I boot_progress_ams_ready:I ActivityManager:I` 获取系统启动事件。命令可读出仍在缓冲区内的历史事件并继续采集；ADB 接通之前的状态只能根据随后保留下来的记录核对。

### 2026-11-29 两次雷电开机的 94% 进度与终点

证据等级为 `Sample verified`。以雷电前端首次记录 1% 的时刻为各自起点。两次均出现 `CPlayerImpl::onFsInfoBootNotify`，其消息含来宾文件系统容量和剩余空间。随后两次均达到 94%，但只有成功样本出现 `CPlayerImpl::onAndroidStarted`。

| 11 月 29 日的实例 | 从 1% 到文件系统通知 | 从 1% 到首次 94% | 首次 94% 到下一事件 |
| --- | ---: | ---: | --- |
| 00:53 成功样本，4 核、4 GiB | 15.139 秒 | 28.537 秒 | 78.593 秒后前端收到 Android 启动通知 |
| 03:53 失败样本，1 核、1 GiB | 47.989 秒 | 73.640 秒 | 53.801 秒后前端调用 `restartPlayer` |

失败样本进入 94% 之前就比成功样本多用 45.103 秒。两份日志未记录触发重启的判定条件，两个资源参数也同时变化，无法单独归因于 CPU 或内存。`dnconsole.log` 中本轮显式 `quit` 命令出现在首次重启之后 95.318 秒。

可在雷电前端日志目录用 `rg -n 'onFsInfoBootNotify|progress: (1|94)\b|CPlayerImpl::(onAndroidStarted|restartPlayer)' leidian2.log leidian3.log` 筛选事件。只取上表两次开机的时间窗，从首次 94% 到各自的启动通知或重启计算时间差。

### 2026-11-29 单核 1 GiB 实例在 ADB 就绪前重启

证据等级为 `Sample verified`。临时雷电实例的虚拟机日志确认配额为 1 个虚拟 CPU 和 1024 MiB 内存。前端最后报告启动进度 94%，03:55:35.174 调用 `restartPlayer`，随后记录 `exit_94`。Windows 应用事件 1000 在 03:55:41.149 报告同一实例的后端进程 `Ld9BoxHeadless.exe` 出现异常 `0xc0000005`，故障模块为 `ntdll.dll`；事件 1001 将其归类为 `APPCRASH`。访问冲突出现在前端请求重启之后，触发首次重启的原因仍未知。

宿主机启动前有 2203 MiB 可用物理内存，约每两秒采样一次，118 次采样的最低值为 1168 MiB。本轮设置的 1024 MiB 保护线没有触发；这组离散样本无法排除其他资源压力。观察到重启后结束试跑，已核实临时实例及其目录被移除。各次 ADB 检查均没有设备，未安装 reader，也没有产生主线程采样数据。

原始证据位于私有采集目录 `reader_sched_20261129_035244`。`first_boot.log` 的 SHA-256 为 `8e559200439811ccfa634c2dc0deb85f73b8dcb6dce7a8518a25ac3c3c678f63`，`frontend_restart.txt` 的 SHA-256 为 `7c6edc9f2c277e48651363c4298744b33c3a41393b6455b34a6d80542c73965f`。Windows 事件摘录与宿主机采样分别见同目录的 `host_crash_summary.json`、`host_memory_mib.log`。

### 2026-11-29 冷启动时采集主线程 CPU 与运行队列计数

证据等级为 `Sample verified`，限于 POSIX shell 和模拟 procfs 输入。为补齐启动日志空档，可用[主线程采样脚本](../platforms/bytedance/tomato/sample_main_thread.sh)在已连接的设备上采集。设备端通过一次 ADB shell 会话等待目标主进程出现，再固定到该进程的主线程目录，默认约每秒取样一次，共 160 次。脚本不启动应用或模拟器。准备冷启动时，在归档仓库目录运行以下 PowerShell 命令，把 `$serial` 设为目标设备，将 CSV 保存在本地采集目录。

```powershell
adb -s $serial push platforms/bytedance/tomato/sample_main_thread.sh /data/local/tmp/reader-main-sample.sh
adb -s $serial shell -T sh /data/local/tmp/reader-main-sample.sh com.dragon.read 160 > $captureCsv
```

第二条命令等待进程出现期间，从另一终端执行正常冷启动。若进程已经运行，脚本会直接采样该进程。输出含设备时间、开机秒数、PID、线程启动时刻和状态。相邻行 `user_ticks`、`system_ticks` 的增量是实际占用 CPU 的时钟滴答数；换算为秒需要设备的 `CLK_TCK`。当内核提供调度计数时，`runtime_ns` 记录累计运行时间，`runqueue_ns` 的正增量说明线程已可运行但在等 CPU。等待统计开关关闭或无法确认时，运行队列列为 `NA`。单个瞬时状态无法区分整个采样间隔中的锁等待与 I/O 等待。主线程的必需数据不可读或进程提前结束时，命令会以非零状态退出；文件可能包含此前成功采集的行。

离线测试覆盖两行计数、调度统计不可用、进程中途退出和进程名不匹配。在有 POSIX `sh` 的环境可运行 `python -m unittest discover -s platforms/bytedance/tomato/python -p test_sample_main_thread.py` 复核。reader 设备的 procfs 权限及采样实际开销仍待测。

### 2026-11-28 主线程日志空档中的进程内存

证据等级为 `Sample verified`。较早的 `startup.log` 在 01:52:21.608 结束，覆盖 82.910 秒主线程日志空档的前半段。对齐同一次启动的两份采集，短日志没有补出空档中的 reader 主线程事件。系统服务则在 01:51:38.068 和 01:52:02.549 对同一 reader 主进程采样。对应的两条 `am_pss` 记录在短日志第 203、346 行及延长日志第 190、316 行逐字相同。

两次采样间隔 24.481 秒。按共享页比例分摊的驻留内存（PSS）从 51.63 增至 111.01 MiB，私有驻留内存（USS）从 43.20 增至 103.53 MiB，两次进程 SwapPss 均为零。延长日志第 752 行还记录了启动页 `onCreate` 之前的第三次采样，PSS 为 291.21 MiB。以上为 Android 进程快照，无法定位内存变化来自哪个线程，也不能判定当时宿主机有无换页。字段及单位按 Android 9 的事件定义与写入调用核对。[事件定义](https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-9.0.0_r1/services/core/java/com/android/server/am/EventLogTags.logtags) · [ActivityManagerService](https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-9.0.0_r1/services/core/java/com/android/server/am/ActivityManagerService.java)

### 2026-11-28 冷启动时 Jato 原生库加载与主线程等待

证据等级为 `Sample verified`。在同一份 `startup_extended.log` 中，第 1113 行记录 reader 进程 4035 的工作线程 4085 开始加载 `libjato.so`；第 1188 行该线程的加载调用返回非空句柄。两条记录相隔 7.930 秒，期间同线程没有其他同名加载调用记录。第 1181、1182 行显示该线程获取 `libart.so` 句柄得到零，并记录初始化错误。日志没有给出获取句柄失败的具体原因。

加载返回 6 毫秒后，第 1190 行记录主线程在 `JatoNativeLoader.d()` 等待锁 6.400 秒，持锁方为工作线程 4085，持锁位置为 `Runtime.nativeLoad`。第 1191 行 `dvm_lock_sample` 对同一主线程、方法和持锁位置报告 6400 毫秒，两行描述同一次等待。此等待发生在下节所述的 82.910 秒主线程日志空档之后。现有证据能把这 6.400 秒定位到原生库加载期间的锁竞争，无法单独算出句柄错误对加载时间的影响。

### 2026-11-29 两次冷启动的分段耗时

证据等级为 `Sample verified`。对照 11 月 28 日的 `startup_extended.log` 与 11 月 29 日的 `startup.log`，文件 SHA-256 均与各自冷启动记录一致。取同一启动请求的 ActivityManager `START`、主进程启动与绑定、启动页主线程生命周期事件，按日志时间戳计算相邻事件的间隔。首帧一列使用 `am_activity_launch_time` 事件的日志时间戳。

| 日期 | 启动请求至进程启动 | 进程启动至绑定 | 绑定至 onCreate 记录 | onCreate 至 onResume 记录 | onResume 至首帧记录 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 11 月 28 日 | 1.982 s | 0.955 s | 142.524 s | 2.617 s | 未采到 |
| 11 月 29 日 | 1.014 s | 0.283 s | 43.556 s | 2.845 s | 6.734 s |

从启动请求到记录 `onResume`，两次分别用时 148.078 秒和 47.698 秒。其中绑定至记录 `onCreate` 的区间占 96.25% 和 91.32%，包含应用初始化和启动页的部分生命周期工作。此处测量的是两个日志事件的间隔，不能据此计算 `onCreate` 方法本身的耗时。原始事件分别位于第 4、62、75、1461、1478 行和第 998、1006、1011、1032、1034、1037 行。

11 月 28 日第 109 至 578 行之间，连续 82.910 秒没有 reader 主线程日志。同期另一个进程的四个编译线程合计记录 350 条方法编译耗时日志。这份采集没有主线程的调度轨迹，无法从该段空档判定主线程在等待 CPU、等待 I/O，还是正在执行没有日志的代码。

### 2026-11-28 reader 启动期间的后台编译负载

证据等级为 `Sample verified`。在 `startup_extended.log` 的 reader 主进程启动（第 62 行）至启动页 `onResume`（第 1478 行）之间，另一个进程的四个线程共记录 356 条 `dex2oat` 方法编译耗时日志。按线程计数分别为 96、87、86、87。第 1569 行的编译器汇总记录了 4 个线程、344.722 秒经过时间与 620.756 秒累计 CPU 时间。汇总时间比 `onResume` 晚 21.766 秒。该样本确认后台编译和 reader 启动重叠；日志没有同期宿主机内存采样，不能据此确定内存压力或量化编译造成的启动延迟。

### 2026-11-28 客户端冷启动中实际记录的异常

证据等级为 `Sample verified`。在下节同一份 `startup_extended.log` 中，系统服务在第 173 行记录启动等待超时并释放唤醒锁。77.274 秒后，reader 主线程上的雷电 Java 热补丁报告初始化失败：`DragonReaderVerifyPatch` 没有找到它支持的 DEX 内存映射，并报告 `writeAttempted=false`（第 610、611 行）。按 APK 哈希可以确认安装包身份；该进程同时执行了模拟器提供的热补丁初始化代码。

第 1366 行，reader 进程 4035 的工作线程 4220 在 Jato 获取渲染线程 ID 时报告 `TimeoutException`。8.603 秒后，同一进程的主线程完成启动页 `onResume`（第 1478 行）。其后主线程两次报告跳帧，分别为 367 和 259 帧（第 1948、2223 行）。两处异常的报告时间均晚于系统服务的启动超时警告，耗时的来源尚未确定。本次日志没有 reader 的致命异常记录，也没有可与离线 VM 第 38 条关联的回调事件。

### 2026-11-28 临时雷电实例的客户端冷启动

证据等级为 `Sample verified`。临时 Android API 28 实例上安装的 APK 与上节样本的 SHA-256 一致。从桌面入口启动后，`am start -W` 等待 13606 ms 后返回 `timeout`。在随后保存的 2353 行 `startup_extended.log` 中，第 62 行记录主进程启动，第 75 行记录进程绑定。第 1461、1465、1478 行在同一主线程上依次记录 `SplashActivity` 的 `onCreate`、`onStart`、`onResume`。

延长采集后的焦点查询指向 `com.android.systemui` 的无响应弹窗。日志中没有该客户端的 `Displayed` 或 `am_activity_launch_time` 事件，首帧显示情况仍未知。本次日志也未找到能对应前 30 条回调的账本、第 31 条返回或其后停点的记录。

用 `Get-FileHash startup_extended.log -Algorithm SHA256` 可核对原始日志摘要 `9e3e4e81d3bc49cca2566c57e5710b2d5efc130fbf927ecf1cfdafa6100b757c`。用 `rg -n 'am_(proc_start|proc_bound|on_(create|start|resume)_called):.*com\.dragon\.read' startup_extended.log` 可复核上述五条事件。

同一份冷启动日志也可用[事件顺序校验器](../platforms/bytedance/tomato/python/check_logcat_event_sequence.py)复核。在工具所在目录运行以下命令，最后一个参数中的每个事件由原始日志的标签和完整消息确定。

```sh
python check_logcat_event_sequence.py startup_extended.log --process com.dragon.read --start-line 62 \
  --event 'am_on_create_called=[0,com.dragon.read.pages.splash.SplashActivity,performCreate]' \
  --event 'am_on_start_called=[0,com.dragon.read.pages.splash.SplashActivity,handleStartActivity]' \
  --event 'am_on_resume_called=[0,com.dragon.read.pages.splash.SplashActivity,RESUME_ACTIVITY]'
```

实测输出为 `{"start_line": 62, "pid": 4035, "tid": 4035, "event_lines": [1461, 1465, 1478]}`。输入须为一次连续采集的 UTF-8 `threadtime` 日志，并保留 Activity Manager 的进程启动和退出记录。工具默认使用主线程，也可显式指定 `--tid`。行号按原文件顺序计算，报告只涵盖日志中明确出现的事件。

### 2026-11-27 第三十条回调停点与独立 pthread 对照

证据等级为 `Sample verified`。已保存的相邻报告记录了第三十条回调返回和一次匹配的 libc 解锁。回放停在第三十一条进入前，第三十一条返回及第三十二条停点仍缺运行证据。归档摘要包含两份本地报告的 SHA-256。[证据摘要](../platforms/bytedance/tomato/evidence/callback30_pthread_checkpoint_20261127.json)

有两份原始报告时，可运行 `python check_recorded_callback_boundary.py PREVIOUS.json CANDIDATE.json --returned 30`。该工具检查前序账本、返回标志和随后停点在两份报告中的一致性。[离线校验器](../platforms/bytedance/tomato/python/check_recorded_callback_boundary.py)

独立 pthread 夹具在同一次双核 Android 15 x86_64 QEMU 启动中按关、开、开、关运行 strace。120 对窗口从持锁线程的 futex 超时退出量到下一次单调时钟采样，配对差值中位数为 3.024 ms。两份采集分别有 120 和 60 个跟踪窗口，第二次暂停更长的 7 个窗口均在各次暂停前所在的 CPU 上恢复。此计时结果仅描述该模拟客体。

运行 `python compare_pthread_mutex_strace.py COMPARE.log --resume-cpus` 可复算同次启动记录，`python analyze_pthread_mutex_schedule.py HISTORICAL.log --resume-cpus` 可复算历史记录。将 `PTHREAD_TRACE_DIR` 指向四份原始日志所在目录后，运行 `python test_pthread_recursive_mutex_trace.py -v` 可执行完整回归套件。[夹具、分析器与测试](../platforms/bytedance/tomato/python/pthread_trace/)


### 2026-11-25：五参数格式化值作为第九个 JSON 字符串节点的独立副本

**Sample verified**：从格式化后的原停止入口继续，执行原始
`+0x2888d0 -> +0x2613e4` JSON 字符串追加，以及 `+0x24a424`、`+0x24a480`、
`+0x249168`、`+0x24a214`、`+0x24a1b0` 的节点创建／字符串复制／链表追加路径。
新增 1218 个观察点，538 返回 VM；完整前序格式化 case 在减去本次三次分配后逐字段
保持。入口 cursor `+0x10aa98`、descriptor `0x7004c988`，实际 X0/X1/X2 分别与
原 JSON wrapper、当前 key 指针和格式化 payload 指针相等。

源为前序 StringObject `0x7004c470` 的存活 payload `0x136df440`；其 length=51、
capacity=64、内容及 NUL 保持。原始函数对该 C 字符串创建独立副本，并复制当前
成员名；节点 type 恰为 `0x10`，无字符串引用或常量 key 标志。分配与用途如下：

| 区域 | 地址 | 本轮请求字节数 | 核对内容 |
| --- | --- | --- | --- |
| 新字符串节点 | `0x136df480` | 64 | 完整字段、类型、前后链和两个 owned 指针 |
| 字符串值副本 | `0x136df4c0` | 52 | 与源的 51 字节及 NUL 相等，地址与源不同 |
| 成员名副本 | `0x136d8340` | 3 | 与当前 key 及 NUL 相等，地址与输入不同 |

三个地址来自本窗口内三个独立、仍存活的分配。成员名副本地址曾是早期默认字符串的
八字节 payload，已在前序格式化过程中释放；当前按新三字节分配解释，不因同址恢复
旧对象生命周期。成员名及其摘要不公开；源格式化字符串与 JSON 副本在本窗口内
同时存活，后续析构语义尚未在该连续窗口执行。

追加前为八个存活数值节点，head.prev 正确缓存旧 tail；原始默认 JSON 分配钩子
`+0x381aa0/+0x381aa8` 指向既有 malloc/free PLT 并在窗口内保持。旧节点只允许
两处八字节写入：观察点 520、`+0x24a1ec` 写旧 tail.next，522、`+0x24a1f4`
写 head.prev，实际 X1 均等于新节点。新节点 prev 指向旧 tail、next/child 为 NULL，
其余数值及保留字段为零，value/key 指针与对应新分配相等；链表因此变为八个数值
节点加一个字符串节点。旧八个节点除上述两处链外逐字节保持，旧 owned key 不变。

观察点 535 在 `+0x2888e8` 仅写 packed `+32` 的一个成功字节，其他 39 字节在
函数返回时保持；实际 X0=1，SP/X19-X29 恢复。旧节点先按允许的八字节链槽拆分
写保护，追加完成后将两个已更新链槽和新节点／value／key 加入完整保留集合。
root、wrapper、counter、CRC 存储、TLS 存储和源格式化对象／payload 在新窗口
写保护并在停止时保持；不将允许更新链表误记为整个 JSON 的原样保持。

实际执行原始 malloc PLT 和匹配 Bionic malloc body；新增 alloc 请求为 64、52、3，
无新增 free、allocator GC/flush、SVC、JNI 效果、provider 或导入绑定。
malloc/free/gc/flush 为 633/283/4/4，显式服务计数保持。1218 停于下一 callback
之前，cursor `+0x10aabc`、descriptor `0x7004c970`、wrapper/target
`+0x2888f4 -> +0x28794c`；该 VM call、wrapper、target 均未执行。

本轮重跑相关既有字符串追加组件的 52 项双基址原生/model 对照及 24 项拒绝／页面
回滚检查；新增四项双基址声明组合对照，覆盖八个数值节点后追加 51／300 字节
字符串，完整 guest/image 字节及分配效果顺序相等。一个合成观察器正例和 12 类
保留写入／链写入／结果字节损坏拒绝通过。组件分配器均为声明合成服务，主路径
仍执行原始 Bionic 分配器；其他冻结组件仅引用摘要，不计为本轮新增执行。
新增状态经 79 个祖先类检查无重名，既有模型、祖先验证器与冻结证据未改写。

结论限于声明受控样本；原始 JNI 获取函数体仍由受控八字节 env 写入服务替代。
真实 ART/JVM/Android、完整物理 ABI、并发语义、完整独立 signer 和线上接受均未验证。
公开输出不含输入、字段名、分配内容、源值或其摘要，也不含 GP/FP 寄存器转储。
见 [第九 JSON 字符串节点证据](../platforms/bytedance/tomato/evidence/vm9_native_171_post_crc_json_string_dynamic_20261125.json)。

规范 `--capture --compare-case`、默认离线校验和最终完整性检查通过；公开 case 与
独立原生探针逐字段相等，完整格式化 case 保持，52 项相关既有字符串对照、四项
新增八节点组合对照和 24 项拒绝结果与独立报告一致。24 项损坏证据、四种错误 CLI、
冻结覆盖拒绝及拒绝前后 hash 保持检查通过；公开观察器一个正例及 12 类损坏拒绝
通过。1546 个 tracked 基线文件中 1544 个字节保持，基线内仅追加日志和新属性规则。
79 个祖先类状态名与新增源码语法检查通过。本轮未额外执行完整 `--replay` CLI、
Rust 测试或扫描器单测；已知临时 Git 创建权限限制下的扫描器单测未重试、不记为通过。
