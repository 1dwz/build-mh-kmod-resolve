/* src/mhctl/start.S —— 设备侧一次性 CLI 的入口（-nostdlib 静态链接时 entry 必须是 _start）
 *
 * 要点：把内核给的初始 sp（argc @ sp[0]、argv @ sp[1..]）原样交给 cmain，
 * 然后 exit_group 收尾。**不要写 `int main(void)`** —— 没有 CRT 帮你调它，
 * ld.lld 只会警告 "cannot find entry symbol _start; not setting start address"，
 * 产物能 push 能跑但一进就 SIGSEGV（这一坑在 arm64-jit-test-harness 技能里也记了）。
 */
	.text
	.global _start
	.type _start, %function
_start:
	mov	x0, sp			/* long *sp：sp[0]=argc, sp[1..]=argv */
	bl	cmain
	mov	x8, #94			/* exit_group */
	svc	#0
1:	b	1b
	.size _start, .-_start
