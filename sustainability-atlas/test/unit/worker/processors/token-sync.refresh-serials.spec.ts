import { TokenSyncProcessor, REFRESH_SERIALS_JOB } from '../../../../src/worker/processors/token-sync.processor';
import { NftInfo } from '../../../../src/worker/services/hedera.service';

/** Mirror Node stand-in: serials 1..maxSerial exist, pages of 100 after `fromSerial`. */
function fakeHedera(maxSerial: number, deleted: Set<number>) {
    return {
        getSerials: jest.fn(async (tokenId: string, fromSerial: number) => {
            const nfts: NftInfo[] = [];
            for (let s = fromSerial + 1; s <= maxSerial && nfts.length < 100; s++) {
                nfts.push({ token_id: tokenId, serial_number: s, metadata: '', account_id: '0.0.1', deleted: deleted.has(s) });
            }
            return { nfts, nextLink: null };
        }),
    };
}

async function runRefresh(serials: number[], maxSerial: number, deleted = new Set<number>()) {
    const hedera = fakeHedera(maxSerial, deleted);
    const query = jest.fn().mockResolvedValue([]);
    const processor = new TokenSyncProcessor(hedera as never, { query } as never, { add: jest.fn() } as never);
    await processor.process({ name: REFRESH_SERIALS_JOB, data: { tokenId: '0.0.9', serials } } as never);
    return { hedera, query };
}

describe('TokenSyncProcessor refresh-serials', () => {
    it('fetches one page per 100-serial window, not one per serial', async () => {
        const { hedera } = await runRefresh([150, 5, 50, 151, 400, 5], 1000);
        expect(hedera.getSerials.mock.calls.map(c => c[1])).toEqual([4, 149, 399]);
    });

    it('writes the deleted flag Mirror Node reports', async () => {
        const { query } = await runRefresh([2], 3, new Set([2]));
        const serial2 = query.mock.calls.find(c => c[1][1] === 2);
        expect(serial2?.[1][6]).toBe(true);
    });

    it('moves past a serial Mirror Node does not have', async () => {
        const { hedera } = await runRefresh([7, 9], 5);
        expect(hedera.getSerials.mock.calls.map(c => c[1])).toEqual([6, 8]);
    });

    it('does not touch the token walk watermark', async () => {
        const { query } = await runRefresh([1], 3);
        expect(query.mock.calls.some(c => String(c[0]).includes('UPDATE token_cache'))).toBe(false);
    });

    it('ignores non-positive or non-integer serials', async () => {
        const { hedera } = await runRefresh([0, -3, 1.5], 10);
        expect(hedera.getSerials).not.toHaveBeenCalled();
    });
});
