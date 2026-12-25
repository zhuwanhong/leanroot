# Executed inside the QEMU arm64 guest VM by run.sh.
# Compares leanroot output line-by-line against native/real-root kernel execution.
LR="/lr/leanroot -0 -l -r /lr/rootfs -b /dev -b /proc -b /sys -b /lr/rootfs/dev/shm:/dev/shm -b /lr/l2s:/lr/l2s -w /"
run() {
  m=$1; l=$2; shift 2
  /lr/asuser env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root \
    LEANROOT_LOADER="$l" LEANROOT_TMP_DIR=/lr/tmp LEANROOT_L2S_DIR=/lr/l2s LEANROOT_SECCOMP="$m" \
    ${LEANROOT_NETLINK:+LEANROOT_NETLINK=$LEANROOT_NETLINK} $LR "$@"
}
one() { tr '\n' ' ' | sed 's/ *$//'; }
same() {
  if cmp -s "$3" "$4"; then echo "@@ mode=$1 $2: MATCH ($(wc -l < "$3") lines)"
  else echo "@@ mode=$1 $2: DIFF -> $(diff "$3" "$4" | grep '^[-+][^-+]' | head -12 | one)"; fi
}
P=/lr/rootfs/probe
L=/lr/leanroot-loader

echo "@@ native auxv: $($P/auxv 2>&1 | one)"
$P/hello4k > /tmp/h4k.out 2>&1; echo "@@ native hello4k: rc=$? $(cat /tmp/h4k.out | one)"

mkdir -p /tmp/ref /ref
chmod 777 /tmp/ref /ref
/lr/asuser $P/sem /tmp/ref/sem > /tmp/sem.ref 2>&1
sed -i 's/^io_uring_setup(4, NULL): .*/io_uring_setup(4, NULL): ENOSYS/' /tmp/sem.ref
/lr/asuser $P/udg /tmp/ref/u > /tmp/udg.ref 2>&1
unshare -m --propagation private $P/mnt2 /ref/m2 > /tmp/mnt2.ref 2>&1 || echo "@@ ref failed mnt2: $(tail -2 /tmp/mnt2.ref | one)"

for n in rowrite nsjoin mprop mhidden userns userns2 nsmisc idrace caps own fcaps xattr timens pidns netns perm suid secfilt pidns2 waitid siginfo netlink nlhost peercred scmcred taskdir killgrp pidfdsig procnet netaddr pidproc pidfutex timerfd2 fdlocks sigwho execcomm fdcap timens2 sigign sigstale taskdir2 procnet2 netns2 upeer locks2 futexrq rtnl2; do
  unshare -m --propagation private $P/$n /ref/$n > /tmp/$n.ref 2>&1 || echo "@@ ref failed $n: $(tail -2 /tmp/$n.ref | one)"
done
$P/nlsig 400 > /tmp/nlsig.ref 2>&1 || echo "@@ ref failed nlsig: $(tail -2 /tmp/nlsig.ref | one)"
unshare -m --propagation private $P/tnstop > /tmp/tnstop.ref 2>&1 || echo "@@ ref failed tnstop: $(tail -2 /tmp/tnstop.ref | one)"
echo "@@ native nlsig: $(cat /tmp/nlsig.ref | one)"

tfdc() {
  o=$1; shift
  "$@" > "$o" 2>&1 &
  k=0; while [ $k -lt 200 ] && ! grep -q 等拨钟 "$o" 2>/dev/null; do sleep 0.1; k=$((k+1)); done
  $P/tfdcancel set
  wait $!
}
tfdc /tmp/tfdcancel.ref $P/tfdcancel wait
echo "@@ native tfdcancel: $(cat /tmp/tfdcancel.ref | one)"

[ -x $P/sysv_shm ] && /lr/asuser $P/sysv_shm 1291845632 > /tmp/shm.ref 2>&1
/lr/asuser $P/svsem 1397096448 > /tmp/svsem.ref 2>&1
/lr/asuser $P/svmsg 1297285120 > /tmp/svmsg.ref 2>&1
/lr/asuser $P/svstress 1398000000 4 150 > /tmp/svstress.ref 2>&1
for sc in chroot mount; do
  [ -x $P/mounts ] && unshare -m --propagation private $P/mounts $sc /tmp/ref/fe-$sc > /tmp/fe-$sc.ref 2>&1
done

$P/binfmt setup /lr/rootfs/bf /bf
$P/binfmt all /lr/rootfs /bf > /tmp/binfmt.ref 2>&1
$P/binfmt list /bf > /tmp/binfmt.cases
bf_first() {
  md=$1
  while IFS="$(printf '\t')" read -r name cwd path a1 a2; do
    set -- "$path"; [ -n "$a1" ] && set -- "$@" "$a1"; [ -n "$a2" ] && set -- "$@" "$a2"
    if [ "$md" = native ]; then $P/binfmt one /lr/rootfs "$cwd" "$@" > /tmp/bf.o 2> /tmp/bf.e < /dev/null
    else run "$md" $L -w "$cwd" "$@" > /tmp/bf.o 2> /tmp/bf.e < /dev/null; fi
    echo "== $name rc=$?"; cat /tmp/bf.o; echo "-- stderr"; cat /tmp/bf.e
  done < /tmp/binfmt.cases
}
bf_first native > /tmp/binfmt-first.ref
echo "@@ native binfmt-first sh: $(grep -A3 '^== sh ' /tmp/binfmt-first.ref | one)"

for m in 1 0; do
  echo "@@ mode=$m sh: $(run $m $L /bin/sh -c 'echo hi; id -u; uname -m; ls /bin | wc -l' 2>&1 | one)"
  echo "@@ mode=$m auxv: $(run $m $L /probe/auxv 2>&1 | one)"
  echo "@@ mode=$m hello: $(run $m $L /probe/hello 2>&1 | one)"
  echo "@@ mode=$m hello4k: $(run $m $L /probe/hello4k 2>&1 | one)"
  echo "@@ mode=$m basic: $(run $m $L /bin/sh -c 'echo a b c | wc -w; (cd /tmp && pwd); touch /tmp/f && chown 1:1 /tmp/f && echo chown-ok; su nobody -s /bin/sh -c "id -u"; ln /tmp/f /tmp/g && stat -c %h /tmp/f; rm /tmp/f /tmp/g' 2>&1 | one)"
  if [ -e /lr/leanroot-loader-jni ]; then
    echo "@@ mode=$m jni-loader: $(run $m /lr/leanroot-loader-jni /bin/sh -c 'echo hi; ls /bin | wc -l' 2>&1 | one)"
  fi
  if [ -e /lr/leanroot-loader-old ]; then
    run $m /lr/leanroot-loader-old /bin/sh -c 'echo hi' > /tmp/old.out 2>&1; orc=$?
    echo "@@ mode=$m old-loader: rc=$orc out=[$(cat /tmp/old.out | one)]"
  fi
  run $m $L /probe/sem /tmp/sem-$m > /tmp/sem.lr 2>&1; same $m sem /tmp/sem.ref /tmp/sem.lr
  run $m $L /probe/udg /tmp/u$m > /tmp/udg.lr 2>&1; same $m udg /tmp/udg.ref /tmp/udg.lr
  run $m $L /probe/mnt2 /tmp/m2-$m > /tmp/mnt2.lr 2>&1; same $m mnt2 /tmp/mnt2.ref /tmp/mnt2.lr
  for n in rowrite nsjoin mprop mhidden userns userns2 nsmisc idrace caps own fcaps xattr timens pidns netns perm suid secfilt pidns2 waitid siginfo netlink peercred scmcred taskdir killgrp pidfdsig procnet netaddr pidproc pidfutex timerfd2 fdlocks sigwho execcomm fdcap timens2 sigign sigstale taskdir2 procnet2 netns2 upeer locks2 futexrq rtnl2; do
    run $m $L /probe/$n /tmp/$n-$m > /tmp/$n.lr 2>&1; same $m $n /tmp/$n.ref /tmp/$n.lr
  done
  LEANROOT_NETLINK=emulate run $m $L /probe/nlhost /tmp/nh-$m > /tmp/nlhost.lr 2>&1; same $m nlhost /tmp/nlhost.ref /tmp/nlhost.lr
  run $m $L /probe/binfmt all - /bf > /tmp/binfmt.lr 2>&1; same $m binfmt /tmp/binfmt.ref /tmp/binfmt.lr
  bf_first $m > /tmp/binfmt-first.lr; same $m binfmt-first /tmp/binfmt-first.ref /tmp/binfmt-first.lr
  if [ "$m" = 1 ]; then
    run $m $L /probe/tnstop > /tmp/tnstop.lr 2>&1; same $m tnstop /tmp/tnstop.ref /tmp/tnstop.lr
  fi
  LEANROOT_NETLINK=emulate run $m $L /probe/nlsig 400 > /tmp/nlsig.lr 2>&1; same $m nlsig /tmp/nlsig.ref /tmp/nlsig.lr
  tfdc /tmp/tfdcancel.lr run $m $L /probe/tfdcancel wait; same $m tfdcancel /tmp/tfdcancel.ref /tmp/tfdcancel.lr
  run $m $L /probe/svsem $((1397096464 + m * 16)) > /tmp/svsem.lr 2>&1; same $m svsem /tmp/svsem.ref /tmp/svsem.lr
  run $m $L /probe/svmsg $((1297285136 + m * 16)) > /tmp/svmsg.lr 2>&1; same $m svmsg /tmp/svmsg.ref /tmp/svmsg.lr
  run $m $L /probe/svstress $((1398000256 + m * 256)) 4 150 > /tmp/svstress.lr 2>&1; same $m svstress /tmp/svstress.ref /tmp/svstress.lr
  if [ -x $P/sysv_shm ]; then
    run $m $L /probe/sysv_shm $((1291845633 + m)) > /tmp/shm.lr 2>&1; same $m sysv_shm /tmp/shm.ref /tmp/shm.lr
  fi
  for sc in chroot mount; do
    [ -x $P/mounts ] || continue
    run $m $L /probe/mounts $sc /tmp/fe-$sc-$m > /tmp/fe.lr 2>&1; same $m "mounts-$sc" /tmp/fe-$sc.ref /tmp/fe.lr
  done
  mkdir -p /lr/outside; chmod 777 /lr/outside; echo TOPSECRET > /lr/outside/secret.txt; chown 65534 /lr/outside /lr/outside/secret.txt
  echo "@@ mode=$m escape: $(run $m $L /probe/esc link ../outside/secret.txt /tmp/esc-$m 2>&1 | one) outside=[$(cat /lr/outside/secret.txt | one)] regular=$([ -f /lr/outside/secret.txt ] && [ ! -L /lr/outside/secret.txt ] && echo yes || echo NO)"

  # Dual-bind alias probe (same host dir mounted at /root/projects/demo and /work)
  BA=/tmp/ba-$m
  rm -rf "$BA"
  mkdir -p "$BA/.git/worktrees/wt01/modules/third_party/submod" \
           "$BA/.worktrees/wt01/third_party/submod" \
           "$BA/sub/deep" "$BA/ren_a"
  printf 'ok\n' > "$BA/marker"
  chmod -R 777 "$BA"
  chown -R 65534:65534 "$BA"
  ba_out=$(/lr/asuser env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root \
    LEANROOT_LOADER="$L" LEANROOT_TMP_DIR=/lr/tmp LEANROOT_L2S_DIR=/lr/l2s LEANROOT_SECCOMP="$m" \
    /lr/leanroot -0 -l -r /lr/rootfs -b /dev -b /proc -b /sys -b /lr/rootfs/dev/shm:/dev/shm -b /lr/l2s:/lr/l2s \
    -b "$BA:/root/projects/demo" -b "$BA:/work" -w /work /probe/bindalias 2>&1 | one)
  if [ "$ba_out" = "PASS" ]; then echo "@@ mode=$m bindalias: PASS"
  else echo "@@ mode=$m bindalias: FAIL -> $ba_out"; fi
  rm -rf "$BA"

  # 账不能决定相对路径的基准目录：模拟挂载一开，账按 (dev, ino) 记开 / chdir 那一刻的路径；
  # 目录改名、删掉、inode 复用之后，继承当前目录 / 目录描述符的子进程必须仍落在内核说的那个目录里
  # VM 里 /tmp 是 tmpfs（inode 号只增不复用），ptrace 在 QEMU 里又慢 —— inode 复用那一格限 2000 次，等不到就如实印「没验到」
  # （主机集成测试在会复用 inode 的文件系统上跑满它）
  sb_out=$(run $m $L /probe/stalebase /tmp/stalebase-$m 2000 2>&1 | one)
  case "$sb_out" in
    PASS|"PASS ("*) echo "@@ mode=$m stalebase: $sb_out" ;;
    *) echo "@@ mode=$m stalebase: FAIL -> $sb_out" ;;
  esac
  rm -rf /tmp/stalebase-$m
done
