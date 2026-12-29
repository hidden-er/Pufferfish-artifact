"""Adapt v1's stock Relay-with-proof to per-partition Folium execution."""


def adapt(name, s):
    if name == "core/txpool.go":
        s = s.replace("import (", 'import (\n "os"\n "encoding/json"\n "fmt"')
        s = s.replace("nextInput uint64", "nextInput uint64\n inputOrder []uint64")
        a = s.index("if txpool.pendingInputs == nil")
        b = s.index("\n}", a)
        s = (
            s[:a]
            + """for _,tx:=range txs {
            if tx.Relayed { txpool.TxQueue=append(txpool.TxQueue,tx);continue }
            if txpool.pendingInputs==nil {
                txpool.pendingInputs=make(map[uint64]*Transaction)
                data,err:=os.ReadFile(fmt.Sprintf("order-%d.json",utils.Addr2Shard(tx.Sender)));if err!=nil{panic(err)}
                if err=json.Unmarshal(data,&txpool.inputOrder);err!=nil{panic(err)}
            }
            if txpool.pendingInputs[tx.Nonce]!=nil {panic("duplicate input")}
            txpool.pendingInputs[tx.Nonce]=tx
        }
        for txpool.nextInput<uint64(len(txpool.inputOrder)) {
            id:=txpool.inputOrder[txpool.nextInput]
            tx:=txpool.pendingInputs[id]; if tx==nil {break}
            txpool.TxQueue=append(txpool.TxQueue,tx); delete(txpool.pendingInputs,id); txpool.nextInput++
        }"""
            + s[b:]
        )
    elif name.endswith("/pbft.go"):
        s = s.replace("import (", 'import (\n audit "local.test/foliumnative"')
        s = s.replace(
            "p.sequenceID = p.CurChain.CurrentBlock.Header.Number + 1",
            "if nodeID==0 {audit.HistoricalPrime()}\n p.sequenceID = p.CurChain.CurrentBlock.Header.Number + 1",
        )
    elif name.startswith("chain/"):
        s = s.replace("Index:t.Nonce", "Index:t.Nonce,Relayed:t.Relayed").replace(
            "audit.HistoricalExecute(bh.Number",
            "audit.HistoricalExecuteIn(int(bc.ChainConfig.ShardID),bh.Number",
        )
        # Input BlockSize is the TOTAL per proposal period. Remainder seats
        # belong to the lowest partition IDs, exactly preserving the budget.
        old = "bc.Txpool.PackTxs(bc.ChainConfig.BlockSize)"
        assert s.count(old) == 1
        s = s.replace(
            old,
            "bc.Txpool.PackTxs((bc.ChainConfig.BlockSize+bc.ChainConfig.ShardNums-1-bc.ChainConfig.ShardID)/bc.ChainConfig.ShardNums)",
        )
    elif name.endswith("pbftInside_module.go"):
        s = s.replace("Index:t.Nonce", "Index:t.Nonce,Relayed:t.Relayed").replace(
            "audit.HistoricalCommit(block.Header.Number",
            "audit.HistoricalCommitIn(int(rphm.pbftNode.ShardID),block.Header.Number",
        )
    elif name.startswith("supervisor/"):
        s = s.replace("import (", 'import (\n "blockEmulator/utils"')
        a = s.index("tx:=txlist[start:end]")
        b = s.index("for _,t:=range tx{fmt.Fprintf", a)
        e = s.index("\n", b)
        s = (
            s[:a]
            + """groups:=make(map[int][]*core.Transaction)
                for _,tx:=range txlist[start:end] {g:=utils.Addr2Shard(tx.Sender);groups[g]=append(groups[g],tx)}
                time.Sleep(time.Until(first.Add(time.Duration(int64(start)*1000000000/int64(params.InjectSpeed)))))
                for sid:=0;sid<params.ShardNum;sid++{
                    tx:=groups[sid];if len(tx)==0{continue}
                    data,e:=json.Marshal(message.InjectTxs{Txs:tx,ToShardID:uint64(sid)});if e!=nil{panic(e)}
                    stamp:=time.Now().UnixNano()
                    networks.TcpDial(message.MergeMessage(message.CInject,data),rthm.IpNodeTable[uint64(sid)][0])
                    for _,t:=range tx{fmt.Fprintf(w,"%d,%d\\n",t.Nonce,stamp)}
                }"""
            + s[e:]
        )
    return s
