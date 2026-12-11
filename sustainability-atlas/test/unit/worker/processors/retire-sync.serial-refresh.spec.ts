jest.mock('../../../../src/worker/services/retire-event.decoder', () => ({
    RETIRE_EXECUTED_TOPIC: '0xexecuted',
    decodeRetireEvent: () => ({
        accountId: '0.0.9',
        accountAddress: '0x09',
        tokens: [{ tokenId: '0.0.5', tokenAddress: '0x05', count: 0, serials: [3, 4, 3] }],
    }),
}));

import { RetireSyncProcessor } from '../../../../src/worker/processors/retire-sync.processor';
import { REFRESH_SERIALS_JOB } from '../../../../src/worker/processors/token-sync.processor';

/** Page 1 carries one executed retirement; page 2 fails like a mirror node outage. */
function setup(nftTokenIds: string[]) {
    const query = jest.fn(async (sql: string) => {
        if (sql.includes('SELECT log_watermark')) return [{ log_watermark: null }];
        if (sql.includes('FROM token_cache')) return nftTokenIds.map(tokenId => ({ tokenId }));
        return [];
    });
    const hedera = {
        getContractLogs: jest.fn()
            .mockResolvedValueOnce({
                logs: [{ topics: ['0xexecuted'], data: '0x', timestamp: '100.000000001', index: 0 }],
                nextLink: '/next',
            })
            .mockRejectedValueOnce(new Error('mirror down')),
        getAccountId: jest.fn(),
    };
    const tokenQueue = { add: jest.fn().mockResolvedValue(undefined) };
    const processor = new RetireSyncProcessor(hedera as never, { query } as never, { add: jest.fn() } as never, tokenQueue as never);
    const run = () => processor.process({ data: { contractId: '0.0.77' } } as never);
    return { query, tokenQueue, run };
}

describe('RetireSyncProcessor serial refresh', () => {
    it('queues the refresh for a page before moving the watermark, so a later failure cannot lose it', async () => {
        const { query, tokenQueue, run } = setup(['0.0.5']);

        await expect(run()).rejects.toThrow('mirror down');

        expect(tokenQueue.add).toHaveBeenCalledTimes(1);
        const [name, data, opts] = tokenQueue.add.mock.calls[0];
        expect(name).toBe(REFRESH_SERIALS_JOB);
        expect(data).toEqual({ tokenId: '0.0.5', serials: [3, 4] });
        expect(opts).toMatchObject({ removeOnComplete: true, removeOnFail: true, lifo: true });

        const watermarkCall = query.mock.calls.findIndex(c => String(c[0]).includes('UPDATE contract_cache'));
        expect(watermarkCall).toBeGreaterThan(-1);
        expect(tokenQueue.add.mock.invocationCallOrder[0])
            .toBeLessThan(query.mock.invocationCallOrder[watermarkCall]);
    });

    it('queues nothing for a token that is not an NFT', async () => {
        const { tokenQueue, run } = setup([]);
        await expect(run()).rejects.toThrow('mirror down');
        expect(tokenQueue.add).not.toHaveBeenCalled();
    });
});
