import { getStore } from '@netlify/blobs';
import core from './_core.cjs';

export const config = {
  path: '/api/*',
};

export default core.createHandler({ getStore });
